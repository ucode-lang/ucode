#!/usr/bin/env ucode
/*
 * https-server.uc - a small event driven HTTPS server built on the ucode
 * socket, crypto and uloop modules.
 *
 * The server never blocks on a client.  Every accepted peer socket is watched
 * by a uloop.handle(), which makes the descriptor non-blocking, and the TLS
 * connection is advanced a step at a time from the event callback.  A single
 * thread therefore serves many concurrent clients.
 *
 * A crypto.TLSSocket on a non-blocking descriptor reports its progress through
 * four methods:
 *
 *   handshake()  null while the peer still has to send or receive data, true
 *                once the cipher is established, an exception when it failed
 *   read()       null when no plaintext is available
 *   wanted()     the I/O direction the last operation waits for: "read",
 *                "write" or null when nothing is pending
 *   flush()      retransmits the bytes of a write() the transport could not
 *                take yet, telling whether the socket drained
 *
 * After each callback the connection re-arms its handle for the direction
 * reported by wanted(), which is what uloop.handle#events() is for.
 *
 * Usage:
 *
 *   examples/https-server.uc generate               # write a self signed key.pem/cert.pem
 *   examples/https-server.uc serve                  # listen on 127.0.0.1:8443
 *   examples/https-server.uc serve --host 0.0.0.0 --port 4443
 *   examples/https-server.uc serve --cert cert.pem --key key.pem
 *   examples/https-server.uc serve --index page.html --timeout 30
 *
 * Trying it out:
 *
 *   curl -k https://127.0.0.1:8443/
 *   curl -k https://127.0.0.1:8443/time
 *   curl -k https://127.0.0.1:8443/headers
 *   curl -k https://127.0.0.1:8443/cert
 *   curl -k https://127.0.0.1:8443/slow
 *   curl -k --data '{"hello":"world"}' https://127.0.0.1:8443/echo
 *
 * The generate mode makes the private key with the crypto module and runs
 * openssl(1) for the self signing step, since the crypto module parses and
 * verifies certificates but does not issue them.
 */
import * as socket from 'socket';
import * as crypto from 'crypto';
import * as uloop from 'uloop';
import * as fs from 'fs';
import * as io from 'io';

const VERSION = '1.0';

/* refuse absurd requests, the whole request is buffered in memory */
const MAX_HEADER_SIZE = 16384;
const MAX_BODY_SIZE = 65536;

/* a client which connects but never sends anything would stay watched forever */
const IDLE_TIMEOUT = 60;

const STATUS_TEXT = {
	'200': 'OK',
	'204': 'No Content',
	'400': 'Bad Request',
	'404': 'Not Found',
	'405': 'Method Not Allowed',
	'408': 'Request Timeout',
	'413': 'Payload Too Large',
	'431': 'Request Header Fields Too Large',
	'500': 'Internal Server Error',
	'501': 'Not Implemented',
	'503': 'Service Unavailable',
	'505': 'HTTP Version Not Supported'
};

const ROUTES = [
	'GET  /              this page',
	'GET  /time          current server time',
	'GET  /headers       the request headers as received',
	'GET  /cert          information about the TLS server certificate',
	'GET  /status/NNN    respond with an arbitrary status code',
	'*    /echo          reply with the request body',
	'GET  /slow          a response deliberately split into several writes'
];

/* ucode resolves function declarations in source order, so the definitions
 * below are ordered by dependency: everything a function calls is declared
 * above it. */

/* ucode has no strftime(), so format the timestamp by hand.  gmtime() returns
 * a zero based wday/yday but a full year and a one based month. */
function iso8601(t) {
	let g = gmtime(t);

	return sprintf('%04d-%02d-%02dT%02d:%02d:%02dZ',
		g.year, g.mon, g.mday, g.hour, g.min, g.sec);
}

/*
 * Request framing
 *
 * Returns the offset and length of the empty line terminating the header
 * block, or null while it has not been received in full.
 */
function header_end(data) {
	let crlf = index(data, '\r\n\r\n');
	let lf = index(data, '\n\n');

	if (crlf >= 0 && (lf < 0 || crlf <= lf))
		return { off: crlf, len: 4 };

	if (lf >= 0)
		return { off: lf, len: 2 };

	return null;
}

/* Look up a single header value in a raw request, header names are case
 * insensitive. */
function header_get(data, name) {
	let end = header_end(data);
	let lines = split(substr(data, 0, end != null ? end.off : length(data)), /\r?\n/);
	let needle = lc(name);

	for (let line in lines) {
		let colon = index(line, ':');

		if (colon <= 0)
			continue;

		if (lc(trim(substr(line, 0, colon))) === needle)
			return trim(substr(line, colon + 1));
	}

	return null;
}

/* Returns the announced body length, a malformed value counts as none. */
function request_body_length(data) {
	let clen = int(header_get(data, 'content-length') ?? '0');

	return clen != null && clen > 0 ? clen : 0;
}

/* Returns the number of bytes the first request in the buffer occupies, or
 * null while it has not been received in full. */
function request_length(data) {
	let end = header_end(data);

	if (end == null)
		return null;

	return end.off + end.len + request_body_length(data);
}

/* Returns true once the header block and, for requests announcing one, the
 * announced body have been received. */
function request_complete(c) {
	let used = request_length(c.request);

	return used != null && length(c.request) >= used;
}

function request_parse(c) {
	let end = header_end(c.request);
	let lines = split(substr(c.request, 0, end.off), /\r?\n/);
	let fields = split(shift(lines) ?? '', /\s+/);

	if (length(fields) < 2 || fields[0] === '')
		return null;

	let headers = {};

	for (let line in lines) {
		let colon = index(line, ':');

		if (colon <= 0)
			continue;

		headers[lc(trim(substr(line, 0, colon)))] = trim(substr(line, colon + 1));
	}

	let version = fields[2] ?? 'HTTP/1.0';
	let closing = lc(headers['connection'] ?? (version !== 'HTTP/1.1' ? 'close' : 'keep-alive'));

	return {
		method: uc(fields[0]),
		path: fields[1],
		version: version,
		headers: headers,
		body: substr(c.request, end.off + end.len),
		keepalive: closing !== 'close'
	};
}

/*
 * Server state
 */
let cfg = {
	host: '127.0.0.1',
	port: 8443,
	cert: 'cert.pem',
	key: 'key.pem',
	name: 'localhost',
	index: null,
	timeout: IDLE_TIMEOUT
};

let server_ctx = null;
let server_cert = null;
let listener = null;
let listener_handle = null;
let connections = [];
let reaper = null;
let stopping = false;

/*
 * Server logging
 *
 * print() and printf() write to a block buffered stream, so when stdout is
 * redirected into a file the log lines of a long running server would appear
 * late.  An io.handle writes unbuffered, which keeps the log useful.
 */
let stdout = io.new(1);

function logf(text) {
	if (stdout != null)
		return stdout.write(text);

	print(text);
}

/*
 * Report a problem and leave with a non-zero status.  ucode's die() would print
 * a stack trace as well, which is of no use for a command line mistake.
 */
function fail(text) {
	warn(text);

	exit(1);
}

/*
 * Responses
 *
 * A response is queued as one or more chunks which the event callback writes
 * one at a time, so a connection whose transport is full cannot block the
 * loop.  /slow splits its body on purpose to show what happens when a TLS
 * write does not fit into the socket buffers.
 */
function response_queue(c, status, type, body, req, split) {
	let keepalive = req != null && req.keepalive && !split;
	let head_only = req != null && req.method === 'HEAD';
	let reason = STATUS_TEXT[sprintf('%d', status)] ?? 'Unknown';
	let chunks = [];

	push(chunks, sprintf(
		'HTTP/1.1 %d %s\r\n' +
		'Server: ucode/https-server %s\r\n' +
		'Content-Type: %s\r\n' +
		'Content-Length: %d\r\n' +
		'Date: %s\r\n' +
		'Connection: %s\r\n\r\n',
		status, reason, VERSION, type, head_only ? 0 : length(body),
		iso8601(time()), keepalive ? 'keep-alive' : 'close'));

	if (!head_only) {
		if (split) {
			/* split the body so that a write can run into a full transport */
			let half = int(length(body) / 2);

			push(chunks, substr(body, 0, half));
			push(chunks, substr(body, half));
		}
		else {
			push(chunks, body);
		}
	}

	c.chunks = chunks;
	c.keepalive = keepalive;
	c.closing = !keepalive;
}

/*
 * Connection bookkeeping
 *
 * A connection owns the raw peer socket, the crypto.TLSSocket wrapping it, the
 * uloop.handle() watching that descriptor and the request accumulated so far.
 */
function connection_new(sock, tls, handle) {
	let c = {
		sock: sock,
		tls: tls,
		handle: handle,
		peer: sock.peername() ?? {},
		request: '',
		chunks: [],
		keepalive: false,
		closing: false,
		last: time()
	};

	push(connections, c);

	return c;
}

/* Close a connection.  TLSSocket#close() performs the TLS shutdown exchange but
 * leaves the descriptor to its owner, so the socket instance accepted from the
 * listening socket has to be closed as well. */
function connection_close(c) {
	let i = index(connections, c);

	if (i >= 0)
		splice(connections, i, 1);

	if (c.handle != null) {
		/* stop watching first, so that no event can reach a connection which is
		 * already being torn down */
		c.handle.delete();
		c.handle = null;
	}

	if (c.tls != null) {
		c.tls.close();
		c.tls = null;
	}

	if (c.sock != null) {
		c.sock.close();
		c.sock = null;
	}

	if (stopping && length(connections) === 0)
		uloop.end();
}

function connection_close_all() {
	while (length(connections) > 0)
		connection_close(connections[0]);
}

/*
 * Arm the handle for exactly the direction the TLS connection is waiting for.
 * A zero mask detaches the descriptor from the loop while keeping the handle
 * object alive, a later events(mask) call re-registers it.
 */
function connection_arm(c) {
	let want = c.tls.wanted();
	let mask = 0;

	if (want === 'read')
		mask |= uloop.ULOOP_READ;
	else if (want === 'write')
		mask |= uloop.ULOOP_WRITE;

	if (mask === 0)
		return null;

	return c.handle.events(mask);
}

/*
 * Routes
 */
function route_index(c, req) {
	if (cfg.index != null) {
		let page = fs.readfile(cfg.index);

		if (page != null)
			return response_queue(c, 200, 'text/html', page, req, false);
	}

	response_queue(c, 200, 'text/plain',
		`ucode https-server example\r\n\r\n${join('\r\n', ROUTES)}\r\n`, req, false);
}

function route_time(c, req) {
	let now = time();

	response_queue(c, 200, 'application/json',
		sprintf('{\n  "epoch": %d,\n  "iso8601": "%s"\n}\n', now, iso8601(now)), req, false);
}

function route_headers(c, req) {
	let lines = [`${req.method} ${req.path} ${req.version}`, `peer: ${c.peer.address}:${c.peer.port}`];

	for (let name in keys(req.headers))
		push(lines, `${name}: ${req.headers[name]}`);

	response_queue(c, 200, 'text/plain', `${join('\r\n', lines)}\r\n`, req, false);
}

function route_cert(c, req) {
	if (server_cert == null)
		return response_queue(c, 404, 'text/plain', 'No certificate available\n', req, false);

	let cipher = c.tls.cipher();

	response_queue(c, 200, 'text/plain', join('\r\n', [
		`subject:    ${server_cert.subject()}`,
		`issuer:     ${server_cert.issuer()}`,
		`valid from: ${server_cert.validFrom()}`,
		`valid to:   ${server_cert.validTo()}`,
		`sha256:     ${server_cert.fingerprint()}`,
		`protocol:   ${c.tls.protocol()}`,
		`cipher:     ${cipher.name} (${cipher.bits} bits)`
	]) + '\r\n', req, false);
}

function route_echo(c, req) {
	if (length(req.body) === 0)
		return response_queue(c, 405, 'text/plain', 'Send a request body to /echo\n', req, false);

	response_queue(c, 200, req.headers['content-type'] ?? 'application/octet-stream',
		req.body, req, false);
}

function route_slow(c, req) {
	let body = '';
	let line = 1;

	/* larger than the socket buffers, so the second write will not fit at once */
	while (line <= 4000) {
		body += `line ${line}\n`;
		line++;
	}

	response_queue(c, 200, 'text/plain', body, req, true);
}

function route_handle(c, req) {
	let path = match(req.path, /^([^?]*)\?/);

	if (path != null)
		req.path = path[1];

	if (req.path === '/' || req.path === '/index.html')
		return route_index(c, req);

	if (req.path === '/time')
		return route_time(c, req);

	if (req.path === '/headers')
		return route_headers(c, req);

	if (req.path === '/cert')
		return route_cert(c, req);

	if (req.path === '/echo')
		return route_echo(c, req);

	if (req.path === '/slow')
		return route_slow(c, req);

	if (req.path === '/status')
		return response_queue(c, 200, 'text/plain', 'Usage: /status/NNN\n', req, false);

	let status = match(req.path, /^[/]status[/](\d{3})$/);

	if (status != null)
		return response_queue(c, int(status[1]), 'text/plain',
			`Status ${status[1]}\n`, req, false);

	response_queue(c, 404, 'text/plain', `Not Found: ${req.path}\n`, req, false);
}

/* Handles the complete request at the front of the connection buffer. */
function request_handle(c) {
	if (header_end(c.request).off > MAX_HEADER_SIZE) {
		c.request = '';

		return response_queue(c, 431, 'text/plain',
			'Request Header Fields Too Large\n', null, false);
	}

	let req = request_parse(c);

	if (req == null) {
		c.request = '';

		return response_queue(c, 400, 'text/plain', 'Bad Request\n', null, false);
	}

	c.last = time();
	route_handle(c, req);

	/* keep-alive keeps whatever the client already pipelined behind the request */
	c.request = c.keepalive ? substr(c.request, request_length(c.request)) : '';
}

/* Queue a response and let the caller write it. */
function request_reject(c, status, text) {
	c.request = '';

	return response_queue(c, status, 'text/plain', text, null, false);
}

/*
 * Serving a connection
 *
 * The callback runs whenever the descriptor becomes readable or writable.  Each
 * invocation advances the connection as far as the transport allows, then
 * re-arms the handle for whatever the TLS socket needs next, so the event loop
 * never waits on a client and no client can stall another one.
 */
function connection_drive(c) {
	while (true) {
		/* step the handshake; on a nonblocking descriptor it usually needs
		 * several rounds and returns null for each of them */
		if (c.tls.protocol() == null) {
			if (c.tls.handshake() == null) {
				if (connection_arm(c) == null)
					return connection_close(c);

				return;
			}
		}

		/* a previous write did not fit into the socket buffers yet */
		if (c.tls.flush() === false) {
			if (connection_arm(c) == null)
				return connection_close(c);

			return;
		}

		/* flush the queued response, one TLS write at a time */
		if (length(c.chunks) > 0) {
			c.tls.write(shift(c.chunks));

			continue;
		}

		if (c.closing) {
			c.tls.close();

			return connection_close(c);
		}

		/* a keep-alive client may already have pipelined the next request; TLS
		 * read() has nothing left to report for data sitting in the request
		 * buffer, so a completed request is served before reading again */
		if (request_complete(c)) {
			request_handle(c);

			continue;
		}

		let chunk = c.tls.read();

		if (chunk == null) {
			/* wanted() tells an empty read apart from a closed connection */
			if (c.tls.wanted() == null) {
				/* the peer performed a clean TLS shutdown */
				return connection_close(c);
			}

			if (connection_arm(c) == null)
				return connection_close(c);

			return;
		}

		c.request += chunk;

		/* The reply of a rejected request is queued, so continue the loop to let
		 * it be written and the handle be armed for writing as needed. */
		if (request_body_length(c.request) > MAX_BODY_SIZE) {
			request_reject(c, 413, 'Payload Too Large\n');

			continue;
		}

		if (length(c.request) > MAX_HEADER_SIZE + MAX_BODY_SIZE) {
			request_reject(c, 431, 'Request Header Fields Too Large\n');

			continue;
		}
	}
}

function connection_serve(peer) {
	let tls = server_ctx.accept(peer, { handshake: false });
	let c = connection_new(peer, tls, null);

	c.handle = uloop.handle(peer, (events, eof, error) => {
		if (error) {
			/* the descriptor failed or was replaced by an unrelated one */
			return connection_close(c);
		}

		/* an event means the transport made progress, which is what the idle
		 * timeout measures, so a slow but living client is not mistaken for a
		 * dead one */
		c.last = time();

		try {
			connection_drive(c);
		}
		catch (e) {
			warn(`${c.peer.address}:${c.peer.port}: ${e.message ?? e}\n`);

			connection_close(c);
		}
	}, uloop.ULOOP_READ);

	if (c.handle == null)
		return connection_close(c);

	logf(sprintf('%d connection(s), %s:%d connected\n',
		length(connections), c.peer.address ?? '?', c.peer.port ?? 0));
}

/*
 * TLS context
 *
 * The crypto module reports unusable key material as exception, so building the
 * context is guarded; the reason ends up in context_error and the caller decides
 * whether that is fatal or merely worth a log line.
 */
let context_error = null;

function context_new() {
	let cert = fs.readfile(cfg.cert);
	let key = fs.readfile(cfg.key);
	let ctx = null;

	context_error = null;

	if (cert == null)
		context_error = `unable to read certificate ${cfg.cert}`;
	else if (key == null)
		context_error = `unable to read private key ${cfg.key}`;

	if (context_error != null)
		return null;

	try {
		/* parseCertificate() is only used for the /cert route; createSecureContext()
		 * loads the very same PEM data into the TLS context itself */
		server_cert = crypto.parseCertificate(cert);

		ctx = crypto.createSecureContext({
			cert: cert,
			key: key,
			minVersion: 'TLSv1.2'
		});
	}
	catch (e) {
		context_error = e.message ?? e;

		return null;
	}

	if (ctx == null)
		context_error = `${cfg.cert} and ${cfg.key} do not match`;

	return ctx;
}

function context_reload() {
	logf(sprintf('reloading %s and %s\n', cfg.cert, cfg.key));

	let ctx = context_new();

	if (ctx == null)
		return logf(`keeping the current context: ${context_error}\n`);

	/* connections accepted earlier keep their own SSL object and are unaffected;
	 * the old context is released once nothing refers to it any more */
	server_ctx = ctx;
}

/*
 * Idle connections
 *
 * A single interval reaps connections which stopped making progress.  A
 * connection holding an unfinished request gets a status reply first, the same
 * way a server answers a client which announced a body it never sends.
 */
function reaper_tick() {
	let now = time();
	let i = length(connections);

	while (i-- > 0) {
		let c = connections[i];

		if (c.closing || now - c.last < cfg.timeout)
			continue;

		if (c.request !== '') {
			logf(sprintf('%s:%d: request not completed within %d s, answering 408\n',
				c.peer.address ?? '?', c.peer.port ?? 0, cfg.timeout));

			request_reject(c, 408, 'Request Timeout\n');

			/* the reply has to be written before the connection can progress,
			 * the TLS socket itself is only interested in reading right now */
			c.handle.events(uloop.ULOOP_WRITE);

			continue;
		}

		logf(sprintf('%s:%d: idle for %d s, closing\n',
			c.peer.address ?? '?', c.peer.port ?? 0, cfg.timeout));

		connection_close(c);
	}
}

/*
 * Shutdown
 *
 * SIGINT and SIGTERM stop listening and let running connections finish their
 * response, the loop terminates once the last connection is closed.  SIGHUP
 * reloads the TLS context, which picks up a renewed certificate without
 * dropping established connections.
 */
function shutdown_start(signal) {
	if (stopping)
		return connection_close_all();

	stopping = true;

	logf(sprintf('%s received, shutting down\n', signal));

	if (listener_handle != null) {
		listener_handle.events(0);
		listener_handle.delete();
		listener_handle = null;
	}

	if (length(connections) === 0)
		return uloop.end();

	/* give responses in flight a moment to drain, then close everything */
	uloop.timer(2000, () => {
		connection_close_all();

		uloop.end();
	});
}

/*
 * Certificate generation
 *
 * The private key comes from the crypto module; openssl is used for the self
 * signing step only, since the module cannot write certificates.
 */
function generate_self_signed() {
	let pair = null;

	try {
		pair = crypto.generateKeyPair('rsa', { modulusLength: 2048 });
	}
	catch (e) {
		fail(`Unable to generate a private key: ${e.message ?? e}\n`);
	}

	if (pair == null || pair.privateKey == null)
		fail('Unable to generate a private key\n');

	if (!fs.writefile(cfg.key, pair.privateKey.export()))
		fail(`Unable to write ${cfg.key}\n`);

	/* the private key is readable by its owner only */
	fs.chmod(cfg.key, 0o600);

	let proc = fs.popen([
		'openssl', 'req', '-x509', '-new', '-key', cfg.key,
		'-out', cfg.cert, '-days', '365',
		'-subj', `/CN=${cfg.name}`,
		'-addext', `subjectAltName=DNS:${cfg.name},IP:${cfg.host}`
	], 'r');

	if (proc == null)
		fail(`Unable to run openssl: ${fs.error()}\n`);

	let output = proc.read();
	let rc = proc.close();

	if (rc != 0)
		return fail(`openssl failed with status ${rc}\n`);

	/* the generated material is checked the way serving would use it */
	if (context_new() == null)
		return fail(`The generated certificate is not usable: ${context_error}\n`);

	let cert = server_cert;

	printf('Wrote %s and %s\n', cfg.key, cfg.cert);
	printf('  subject: %s\n', cert.subject());
	printf('  expires: %s\n', cert.validTo());
	printf('  sha256:  %s\n', cert.fingerprint());
}

/*
 * Command line
 */
function usage(status) {
	printf(
		'Usage: %s generate [options]\n' +
		'       %s serve [options]\n' +
		'\n' +
		'Options:\n' +
		'  --host <addr>    Address to listen on (default 127.0.0.1)\n' +
		'  --port <port>    Port to listen on (default 8443)\n' +
		'  --cert <path>    Certificate PEM file (default cert.pem)\n' +
		'  --key <path>     Private key PEM file (default key.pem)\n' +
		'  --name <host>    Subject name of the generated certificate\n' +
		'  --index <path>   Serve <path> as / instead of the built in page\n' +
		'  --timeout <secs> Close connections idle for <secs> (default 60)\n' +
		'  --help           Show this message\n',
		SCRIPT_NAME, SCRIPT_NAME);

	exit(status);
}

function config_parse() {
	let mode = null;
	let i = 0;

	while (i < length(ARGV)) {
		let arg = ARGV[i];

		if (arg === 'generate' || arg === 'serve') {
			if (mode != null)
				fail(`Unexpected argument ${arg}\n`);

			mode = arg;
		}
		else if (arg === '--help' || arg === '-h') {
			usage(0);
		}
		else if (arg === '--host' || arg === '--port' || arg === '--cert' ||
		         arg === '--key' || arg === '--name' || arg === '--index' ||
		         arg === '--timeout') {
			let name = substr(arg, 2);
			let value = ARGV[++i];

			if (value == null)
				fail(`Missing value for ${arg}\n`);

			if (name === 'port' || name === 'timeout') {
				let num = int(value);

				if (num !== num)
					fail(`${arg} expects a number\n`);

				if (name === 'port')
					cfg.port = num;
				else
					cfg.timeout = num;
			}
			else {
				cfg[name] = value;
			}
		}
		else {
			fail(`Unknown argument ${arg}\n`);
		}

		i++;
	}

	if (mode == null)
		usage(1);

	if (cfg.port < 1 || cfg.port > 65535)
		fail('Port must be between 1 and 65535\n');

	return mode;
}

function main() {
	let mode = config_parse();

	if (mode === 'generate')
		return generate_self_signed();

	server_ctx = context_new();

	if (server_ctx == null)
		fail(`Unable to set up a TLS context: ${context_error}\n`);

	if (uloop.init() == null)
		fail(`Unable to initialize uloop: ${uloop.error()}\n`);

	listener = socket.listen(cfg.host, cfg.port, { socktype: socket.SOCK_STREAM }, 128, true);

	if (listener == null)
		fail(`Unable to listen on ${cfg.host}:${cfg.port}: ${socket.error()}\n`);

	listener_handle = uloop.handle(listener, (events, eof, error) => {
		if (error)
			return fail('The listening socket failed\n');

		let addr = {};
		let peer = listener.accept(addr, socket.SOCK_CLOEXEC);

		if (peer == null)
			return;

		if (stopping) {
			logf(sprintf('refused %s:%d, server is shutting down\n',
				addr.address ?? '?', addr.port ?? 0));

			return peer.close();
		}

		connection_serve(peer);
	}, uloop.ULOOP_READ);

	if (listener_handle == null)
		fail(`Unable to watch the listening socket: ${uloop.error()}\n`);

	if (cfg.timeout > 0)
		reaper = uloop.interval(1000, reaper_tick);

	uloop.signal('SIGINT', () => shutdown_start('SIGINT'));
	uloop.signal('SIGTERM', () => shutdown_start('SIGTERM'));
	uloop.signal('SIGHUP', context_reload);

	let addr = listener.sockname();

	logf(sprintf('Listening on https://%s:%d/ (%s)\n',
		addr.address ?? cfg.host, addr.port ?? cfg.port, crypto.version()));
	logf('Press Ctrl+C to stop\n');

	let rc = uloop.run();

	if (rc == null)
		logf(sprintf('Event loop failed: %s\n', uloop.error()));

	if (reaper != null)
		reaper.cancel();

	connection_close_all();

	if (listener != null)
		listener.close();

	logf('Server stopped\n');
}

main();
