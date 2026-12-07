/*
 * uhttpd - Tiny single-threaded httpd
 *
 *   Copyright (C) 2010-2013 Jo-Philipp Wich <xm@subsignal.org>
 *   Copyright (C) 2013 Felix Fietkau <nbd@openwrt.org>
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include <libubox/blobmsg.h>
#include <errno.h>
#include <limits.h>
#include <netinet/tcp.h>

#include "uhttpd.h"
#include "tls.h"

static LIST_HEAD(clients);
static bool client_done = false;

int n_clients = 0;
struct config conf = {};

const char * const http_versions[] = {
	[UH_HTTP_VER_0_9] = "HTTP/0.9",
	[UH_HTTP_VER_1_0] = "HTTP/1.0",
	[UH_HTTP_VER_1_1] = "HTTP/1.1",
};

const char * const http_methods[] = {
	[UH_HTTP_MSG_GET] = "GET",
	[UH_HTTP_MSG_POST] = "POST",
	[UH_HTTP_MSG_HEAD] = "HEAD",
	[UH_HTTP_MSG_OPTIONS] = "OPTIONS",
	[UH_HTTP_MSG_PUT] = "PUT",
	[UH_HTTP_MSG_PATCH] = "PATCH",
	[UH_HTTP_MSG_DELETE] = "DELETE",
};

void uh_http_header(struct client *cl, int code, const char *summary)
{
	struct http_request *r = &cl->request;
	struct blob_attr *cur;
	const char *enc = "Transfer-Encoding: chunked\r\n";
	const char *conn;
	int rem;

	cl->http_code = code;

	if (!uh_use_chunked(cl))
		enc = "";

	if (r->connection_close)
		conn = "Connection: close";
	else
		conn = "Connection: Keep-Alive";

	ustream_printf(cl->us, "%s %03i %s\r\n%s\r\n%s",
		http_versions[cl->request.version],
		code, summary, conn, enc);

	if (!r->connection_close)
		ustream_printf(cl->us, "Keep-Alive: timeout=%d\r\n", conf.http_keepalive);

	blobmsg_for_each_attr(cur, cl->hdr_response.head, rem)
		ustream_printf(cl->us, "%s: %s\r\n", blobmsg_name(cur),
			       blobmsg_get_string(cur));
}

static void uh_connection_close(struct client *cl)
{
	cl->state = CLIENT_STATE_CLOSE;
	cl->us->eof = true;
	ustream_state_change(cl->us);
}

static void uh_dispatch_done(struct client *cl)
{
	if (cl->dispatch.free)
		cl->dispatch.free(cl);
	if (cl->dispatch.req_free)
		cl->dispatch.req_free(cl);
}

static void client_timeout(struct uloop_timeout *timeout)
{
	struct client *cl = container_of(timeout, struct client, timeout);

	cl->state = CLIENT_STATE_CLOSE;
	cl->request.connection_close = true;
	uh_request_done(cl);
}

static void uh_set_client_timeout(struct client *cl, int timeout)
{
	cl->timeout.cb = client_timeout;
	uloop_timeout_set(&cl->timeout, timeout * 1000);
}

static void uh_keepalive_poll_cb(struct uloop_timeout *timeout)
{
	struct client *cl = container_of(timeout, struct client, timeout);
	int sec = cl->requests > 0 ? conf.http_keepalive : conf.network_timeout;

	uh_set_client_timeout(cl, sec);
	cl->us->notify_read(cl->us, 0);
}

static void uh_poll_connection(struct client *cl)
{
	cl->timeout.cb = uh_keepalive_poll_cb;
	uloop_timeout_set(&cl->timeout, 1);
}

void uh_request_done(struct client *cl)
{
	struct http_request *r = &cl->request;

	uh_chunk_eof(cl);
	uh_dispatch_done(cl);
	blob_buf_init(&cl->hdr_response, 0);
	memset(&cl->dispatch, 0, sizeof(cl->dispatch));

	/* Close the connection even when keep alive is set, when it
	 * contains a request body, as it was not read and we are
	 * currently out of sync. Without handling this the body will be
	 * interpreted as part of the next request.
	 */
	if (r->transfer_chunked || r->content_length > 0)
		cl->request.connection_close = true;

	if (!conf.http_keepalive || cl->request.connection_close)
		return uh_connection_close(cl);

	cl->state = CLIENT_STATE_INIT;
	cl->requests++;
	uh_poll_connection(cl);
}

void __printf(4, 5)
uh_client_error(struct client *cl, int code, const char *summary, const char *fmt, ...)
{
	va_list arg;

	uh_http_header(cl, code, summary);
	ustream_printf(cl->us, "Content-Type: text/html\r\n\r\n");

	uh_chunk_printf(cl, "<h1>%s</h1>", summary);

	if (fmt) {
		va_start(arg, fmt);
		uh_chunk_vprintf(cl, fmt, arg);
		va_end(arg);
	}

	uh_request_done(cl);
}

static void uh_header_error(struct client *cl, int code, const char *summary)
{
	uh_client_error(cl, code, summary, NULL);
	uh_connection_close(cl);
}

static int find_idx(const char * const *list, int max, const char *str)
{
	int i;

	for (i = 0; i < max; i++)
		if (!strcmp(list[i], str))
			return i;

	return -1;
}

/*
 * Locate the first CRLF within the first len bytes of buf, or NULL if there
 * is none.
 *
 * This must not be replaced by strstr(): the ustream read buffer is a fixed
 * size allocation and whatever an earlier read left behind past its tail is
 * still in memory. Depending on the expected NUL terminator is not good
 * enough either - a match beyond the valid data would let the parser write a
 * NUL byte there and hand a length larger than the buffered data to
 * ustream_consume(), which aborts() the whole server.
 */
static char *find_crlf(char *buf, int len)
{
	char *p, *end = buf + len;

	if (len < 2)
		return NULL;

	for (p = memchr(buf + 1, '\n', len - 1); p; p = memchr(p + 1, '\n', end - p - 1))
		if (p[-1] == '\r')
			return p - 1;

	return NULL;
}

static int client_parse_request(struct client *cl, char *data)
{
	struct http_request *req = &cl->request;
	char *type, *path, *version;
	int h_method, h_version;

	type = strtok(data, " ");
	path = strtok(NULL, " ");
	version = strtok(NULL, " ");
	if (!type || !path || !version)
		return CLIENT_STATE_DONE;

	blobmsg_add_string(&cl->hdr, "URL", path);

	memset(&cl->request, 0, sizeof(cl->request));
	h_method = find_idx(http_methods, ARRAY_SIZE(http_methods), type);
	h_version = find_idx(http_versions, ARRAY_SIZE(http_versions), version);
	if (h_method < 0 || h_version < 0) {
		req->version = UH_HTTP_VER_1_0;
		return CLIENT_STATE_DONE;
	}

	req->method = h_method;
	req->version = h_version;
	if (req->version < UH_HTTP_VER_1_1 || !conf.http_keepalive)
		req->connection_close = true;

	return CLIENT_STATE_HEADER;
}

static bool client_init_cb(struct client *cl, char *buf, int len)
{
	char *newline;

	newline = find_crlf(buf, len);
	if (!newline)
		return false;

	if (newline == buf) {
		ustream_consume(cl->us, 2);
		return true;
	}

	*newline = 0;
	blob_buf_init(&cl->hdr, 0);
	cl->state = client_parse_request(cl, buf);
	ustream_consume(cl->us, newline + 2 - buf);
	if (cl->state == CLIENT_STATE_DONE)
		uh_header_error(cl, 400, "Bad Request");

	return true;
}

static bool request_header_check(struct client *cl)
{
	size_t num_transfer_encoding = 0;
	size_t num_content_length = 0;
	struct blob_attr *cur;
	int rem;

	blob_for_each_attr(cur, cl->hdr.head, rem) {
		if (!strcasecmp(blobmsg_name(cur), "Transfer-Encoding"))
			num_transfer_encoding++;
		else if (!strcasecmp(blobmsg_name(cur), "Content-Length"))
			num_content_length++;
	}

	/* Section 3.3.2 of RFC 7230: messages with multiple Content-Length headers
	   containing different values MUST be rejected as invalid. Messages with
	   multiple Content-Length headers containing identical values MAY be
	   rejected as invalid */
	if (num_content_length > 1) {
		uh_header_error(cl, 400, "Bad Request");
		return false;
	}

	/* Section 3.3.3 of RFC 7230: messages with both Content-Length and
	   Transfer-Encoding ought to be handled as an error */
	if (num_content_length > 0 && num_transfer_encoding > 0) {
		uh_header_error(cl, 400, "Bad Request");
		return false;
	}

	return true;
}

static bool rfc1918_filter_check(struct client *cl)
{
	if (!conf.rfc1918_filter)
		return true;

	if (!uh_addr_rfc1918(&cl->peer_addr) || uh_addr_rfc1918(&cl->srv_addr))
		return true;

	uh_client_error(cl, 403, "Forbidden",
			"Rejected request from RFC1918 IP "
			"to public server address");
	return false;
}

static bool tls_redirect_check(struct client *cl)
{
	int rem, port;
	struct blob_attr *cur;
	char *ptr, *url = NULL, *host = NULL;

	if (cl->tls || !conf.tls_redirect)
		return true;

	if ((port = uh_first_tls_port(cl->srv_addr.family)) == -1)
		return true;

	blob_for_each_attr(cur, cl->hdr.head, rem) {
		if (!strcmp(blobmsg_name(cur), "host"))
			host = blobmsg_get_string(cur);

		if (!strcmp(blobmsg_name(cur), "URL"))
			url = blobmsg_get_string(cur);

		if (url && host)
			break;
	}

	if (!url || !host)
		return true;

	if ((ptr = strchr(host, ']')) != NULL)
		*(ptr+1) = 0;
	else if ((ptr = strchr(host, ':')) != NULL)
		*ptr = 0;

	cl->request.disable_chunked = true;
	cl->request.connection_close = true;

	uh_http_header(cl, 307, "Temporary Redirect");

	if (port != 443)
		ustream_printf(cl->us, "Location: https://%s:%d%s\r\n\r\n", host, port, url);
	else
		ustream_printf(cl->us, "Location: https://%s%s\r\n\r\n", host, url);

	uh_request_done(cl);

	return false;
}

#ifdef HAVE_TLS
static bool sni_redirect_check(struct client *cl)
{
	struct sni_redirect *r;

	if (!cl->tls || !cl->ssl.server_name)
		return true;

	list_for_each_entry(r, &conf.sni_redirect, list) {
		if (!strcmp(cl->ssl.server_name, r->host)) {
			cl->request.disable_chunked = true;
			cl->request.connection_close = true;

			uh_http_header(cl, 301, "Moved Permanently");
			ustream_printf(cl->us, "Location: %s\r\n\r\n", r->url);
			uh_request_done(cl);

			return false;
		}
	}

	return true;
}
#else
static bool sni_redirect_check(struct client *cl)
{
	return true;
}
#endif

static void client_header_complete(struct client *cl)
{
	struct http_request *r = &cl->request;

	if (!request_header_check(cl))
		return;

	if (!rfc1918_filter_check(cl))
		return;

	if (!tls_redirect_check(cl))
		return;

	if (!sni_redirect_check(cl))
		return;

	if (r->expect_cont)
		ustream_printf(cl->us, "HTTP/1.1 100 Continue\r\n\r\n");

	switch(r->ua) {
	case UH_UA_MSIE_OLD:
		if (r->method != UH_HTTP_MSG_POST)
			break;

		/* fall through */
	case UH_UA_SAFARI:
		r->connection_close = true;
		break;
	default:
		break;
	}

	uh_handle_request(cl);
}

static long
parse_chunksize(char *buf, char *end)
{
	int size = 0;
	char *p;

	for (p = buf; p < end; p++) {
		int n;

		if (uh_is_digit(*p))
			n = *p - '0';
		else if (uh_is_hexdig(*p))
			n = 10 + (*p | 32) - 'a';
		else
			break;

		if (size > INT_MAX / 16)
			return -1; /* overflow */

		size *= 16;

		if (size > INT_MAX - n)
			return -1; /* overflow */

		size += n;
	}

	if (p == buf)
		return -1; /* empty size */

	/*
	 * Skip optional chunk extensions. RFC 9112 7.1.1 defines
	 *
	 *   chunk-ext      = *( BWS chunk-ext-name [ BWS "=" BWS chunk-ext-val ] )
	 *   chunk-ext-name = token
	 *   chunk-ext-val  = token / quoted-string
	 *
	 * The extensions mean nothing to us, but they have to be skipped
	 * correctly: treating a size line carrying one as malformed would stop
	 * parsing the body of an ordinary, valid request.
	 */
	while (p < end) {
		while (p < end && uh_is_wsp(*p))
			p++;

		if (p >= end)
			break;

		if (*p != ';')
			return -1; /* garbage after size and/or extensions */

		p++;

		if (p >= end || !uh_is_tchar(*p))
			return -1; /* empty chunk-ext-name */

		while (p < end && uh_is_tchar(*p))
			p++;

		while (p < end && uh_is_wsp(*p))
			p++;

		if (p >= end || *p != '=')
			continue;

		p++;

		while (p < end && uh_is_wsp(*p))
			p++;

		if (p < end && *p == '"') {
			/* quoted-string = DQUOTE *( qdtext / quoted-pair ) DQUOTE */
			bool closed = false;

			for (p++; p < end; p++) {
				if (*p == '"') {
					p++;
					closed = true;
					break;
				}

				if (*p == '\\') {
					p++;

					if (p >= end)
						break; /* quoted-pair at the end of the line */

					continue;
				}

				/* qdtext: HTAB / SP / VCHAR, DQUOTE handled above */
				if (!(chartypes[(uint8_t)*p] & (CT_VCHAR | CT_WSP)))
					return -1;
			}

			if (!closed)
				return -1; /* unterminated quoted-string */
		} else {
			if (p >= end || !uh_is_tchar(*p))
				return -1; /* empty chunk-ext-val */

			while (p < end && uh_is_tchar(*p))
				p++;
		}
	}

	return size;
}

static void client_parse_header(struct client *cl, char *data, size_t line_len)
{
	struct http_request *r = &cl->request;
	char *err;
	char *name;
	char *val;
	char *p;

	if (!*data) {
		uloop_timeout_cancel(&cl->timeout);
		cl->state = CLIENT_STATE_DATA;
		client_header_complete(cl);
		return;
	}

	/* Cap header count and cumulative header bytes so a connection
	 * cannot pin an unbounded amount of memory in cl->hdr; line_len
	 * includes the CRLF stripped from the line by the caller.
	 */
	r->header_count++;
	r->header_bytes += line_len;
	if (r->header_count > UH_LIMIT_HEADER_COUNT ||
	    r->header_bytes > UH_LIMIT_HEADER_BYTES) {
		uh_header_error(cl, 431, "Request Header Fields Too Large");
		return;
	}

	val = uh_split_header(data, line_len - 2);
	if (!val) {
		cl->state = CLIENT_STATE_DONE;
		return;
	}

	/* RFC 9110: header field names must be non-empty tokens of
	 * TCHAR characters, which already excludes whitespace (SP/HTAB
	 * carry no VCHAR bit and so fail uh_is_tchar()) and the colon
	 * must immediately follow the name. Reject malformed header
	 * lines to prevent request smuggling via reverse proxies that
	 * may interpret them differently. */
	if (!*data) {
		uh_header_error(cl, 400, "Bad Request");
		return;
	}

	for (name = data; *name; name++) {
		if (!uh_is_tchar(*name)) {
			uh_header_error(cl, 400, "Bad Request");
			return;
		}
		if (*name >= 'A' && *name <= 'Z')
			*name += 'a' - 'A';
	}

	/* RFC 9110 field-content only permits VCHAR/obs-text plus SP and
	 * HTAB; reject embedded control characters (e.g. a bare CR or LF
	 * not part of the line terminator) so a value cannot be used to
	 * smuggle an extra header/request past this parser into one that
	 * treats a lone CR or LF as a line break. */
	for (p = val; *p; p++) {
		if (uh_is_ctl(*p)) {
			uh_header_error(cl, 400, "Bad Request");
			return;
		}
	}

	if (!strcmp(data, "expect")) {
		if (!strcasecmp(val, "100-continue"))
			r->expect_cont = true;
		else {
			uh_header_error(cl, 412, "Precondition Failed");
			return;
		}
	} else if (!strcmp(data, "content-length")) {
		long length;

		errno = 0;
		length = strtol(val, &err, 10);
		if ((err && *err) || errno || length < 0 || length > INT_MAX) {
			uh_header_error(cl, 400, "Bad Request");
			return;
		}
		r->content_length = (int)length;
	} else if (!strcmp(data, "transfer-encoding")) {
		/* RFC 9112 6.1: transfer-coding tokens are case-insensitive.
		 * Reject any coding we do not implement instead of silently
		 * ignoring it, otherwise the body framing would be unknown and
		 * the unread body could be parsed as the next request. */
		if (!strcasecmp(val, "chunked")) {
			r->transfer_chunked = CHUNKED_FIRST;
		} else {
			uh_header_error(cl, 501, "Not Implemented");
			return;
		}
	} else if (!strcmp(data, "connection")) {
		if (!strcasecmp(val, "close"))
			r->connection_close = true;
	} else if (!strcmp(data, "user-agent")) {
		char *str;

		if (strstr(val, "Opera"))
			r->ua = UH_UA_OPERA;
		else if ((str = strstr(val, "MSIE ")) != NULL) {
			r->ua = UH_UA_MSIE_NEW;
			if (str[5] && str[6] == '.') {
				switch (str[5]) {
				case '6':
					if (strstr(str, "SV1"))
						break;
					/* fall through */
				case '5':
				case '4':
					r->ua = UH_UA_MSIE_OLD;
					break;
				}
			}
		}
		else if (strstr(val, "Chrome/"))
			r->ua = UH_UA_CHROME;
		else if (strstr(val, "Safari/") && strstr(val, "Mac OS X"))
			r->ua = UH_UA_SAFARI;
		else if (strstr(val, "Gecko/"))
			r->ua = UH_UA_GECKO;
		else if (strstr(val, "Konqueror"))
			r->ua = UH_UA_KONQUEROR;
	}


	blobmsg_add_string(&cl->hdr, data, val);

	cl->state = CLIENT_STATE_HEADER;
}

void client_poll_post_data(struct client *cl)
{
	struct dispatch *d = &cl->dispatch;
	struct http_request *r = &cl->request;
	enum client_state st;
	char *buf;
	int len;

	if (cl->state == CLIENT_STATE_DONE)
		return;

	while (1) {
		char *sep;
		long chunk_len;
		int offset = 0;
		int cur_len;

		buf = ustream_get_read_buf(cl->us, &len);
		if (!buf || !len)
			break;

		if (!d->data_send)
			return;

		cur_len = min(r->content_length, len);
		if (cur_len) {
			if (d->data_blocked)
				break;

			if (d->data_send)
				cur_len = d->data_send(cl, buf, cur_len);

			r->content_length -= cur_len;
			ustream_consume(cl->us, cur_len);
			continue;
		}

		if (!r->transfer_chunked)
			break;

		if (r->transfer_chunked == CHUNKED_TRAILER) {
			char *tsep = find_crlf(buf, len);

			if (!tsep)
				break;

			if (tsep == buf) {
				/* blank line: end of the (possibly empty) trailer
				 * section, request framing is now complete */
				ustream_consume(cl->us, 2);
				r->transfer_chunked = CHUNKED_OFF;
				break;
			}

			r->header_count++;
			r->header_bytes += tsep + 2 - buf;
			ustream_consume(cl->us, tsep + 2 - buf);

			if (r->header_count > UH_LIMIT_HEADER_COUNT ||
			    r->header_bytes > UH_LIMIT_HEADER_BYTES) {
				/* Too much trailer data; the framing beyond this
				 * point is unknown, so the connection cannot be
				 * safely reused for a subsequent request. */
				r->transfer_chunked = CHUNKED_OFF;
				r->connection_close = true;
				break;
			}

			continue;
		}

		if (r->transfer_chunked == CHUNKED_NEXT) {
			/* The CRLF terminating the data of the previous chunk must
			 * actually be buffered: skipping two bytes that are not
			 * there yet makes the search below start beyond the valid
			 * data of the read buffer. */
			if (len < 2)
				break;

			/* the chunk data must be followed by a literal CRLF;
			 * anything else means the framing is ambiguous, so
			 * bail out and close the connection instead of
			 * silently resyncing on unrelated bytes */
			if (buf[0] != '\r' || buf[1] != '\n') {
				r->content_length = 0;
				r->transfer_chunked = CHUNKED_OFF;
				r->connection_close = true;
				break;
			}

			offset = 2;
		}

		/* a chunk size line is at least one digit plus its CRLF; wait
		 * for the rest of it instead of searching into buffer bytes
		 * that hold no request data */
		if (len < offset + 3)
			break;

		sep = find_crlf(buf + offset, len - offset);
		if (!sep)
			break;

		chunk_len = parse_chunksize(buf + offset, sep);

		/* invalid chunk length, including an empty chunk size line,
		 * leading/trailing garbage or an overflowing value; see
		 * parse_chunksize() */
		if (chunk_len < 0) {
			ustream_consume(cl->us, sep + 2 - buf);
			r->content_length = 0;
			r->transfer_chunked = CHUNKED_OFF;
			/* The remaining buffered body is left unconsumed and its
			 * framing is now unknown. Close the connection so the
			 * leftover bytes are not reparsed as the next request
			 * (request smuggling). */
			r->connection_close = true;
			break;
		}

		if (r->transfer_chunked == CHUNKED_FIRST)
			r->transfer_chunked = CHUNKED_NEXT;
		ustream_consume(cl->us, sep + 2 - buf);
		r->content_length = (int)chunk_len;

		/* empty chunk == eof, but RFC 9112 7.1.3 still permits an
		 * optional trailer section before the request is fully
		 * framed; drain it instead of leaving it for the next
		 * read_cbs state to misparse as a new request. */
		if (!r->content_length) {
			r->transfer_chunked = CHUNKED_TRAILER;
			continue;
		}
	}

	buf = ustream_get_read_buf(cl->us, &len);
	if (!r->content_length && !r->transfer_chunked &&
		cl->state != CLIENT_STATE_DONE) {
		uloop_timeout_cancel(&cl->timeout);
		st = cl->state;

		if (cl->dispatch.data_done)
			cl->dispatch.data_done(cl);

		if (cl->state == st)
			cl->state = CLIENT_STATE_DONE;
	} else if (cl->state == CLIENT_STATE_DATA) {
		/* bound the time spent waiting for an incomplete request body */
		uh_set_client_timeout(cl, conf.network_timeout);
	}
}

static bool client_data_cb(struct client *cl, char *buf, int len)
{
	client_poll_post_data(cl);
	return false;
}

static bool client_header_cb(struct client *cl, char *buf, int len)
{
	char *newline;
	int line_len;

	newline = find_crlf(buf, len);
	if (!newline)
		return false;

	line_len = newline + 2 - buf;
	*newline = 0;
	client_parse_header(cl, buf, line_len);
	ustream_consume(cl->us, line_len);
	if (cl->state == CLIENT_STATE_DATA)
		return client_data_cb(cl, newline + 2, len - line_len);

	return true;
}

typedef bool (*read_cb_t)(struct client *cl, char *buf, int len);
static read_cb_t read_cbs[] = {
	[CLIENT_STATE_INIT] = client_init_cb,
	[CLIENT_STATE_HEADER] = client_header_cb,
	[CLIENT_STATE_DATA] = client_data_cb,
};

void uh_client_read_cb(struct client *cl)
{
	struct ustream *us = cl->us;
	char *str;
	int len;

	client_done = false;
	do {
		str = ustream_get_read_buf(us, &len);
		if (!str || !len)
			break;

		if (cl->state >= array_size(read_cbs) || !read_cbs[cl->state])
			break;

		if (!read_cbs[cl->state](cl, str, len)) {
			if (len == us->r.buffer_len &&
			    cl->state != CLIENT_STATE_DATA &&
			    cl->state != CLIENT_STATE_DONE)
				uh_header_error(cl, 413, "Request Entity Too Large");
			break;
		}
	} while (!client_done);
}

static void client_close(struct client *cl)
{
	if (cl->refcount) {
		cl->state = CLIENT_STATE_CLEANUP;
		return;
	}

	client_done = true;
	n_clients--;
	uh_dispatch_done(cl);
	uloop_timeout_cancel(&cl->timeout);
	if (cl->tls)
		uh_tls_client_detach(cl);
	ustream_free(&cl->sfd.stream);
	close(cl->sfd.fd.fd);
	list_del(&cl->list);
	blob_buf_free(&cl->hdr);
	blob_buf_free(&cl->hdr_response);
	free(cl);

	uh_unblock_listeners();
}

/*
 * Returns true when the full request body has been received, i.e. it is
 * safe to keep the connection alive after the peer has closed its write
 * direction. This distinguishes a legitimate half-close (the client sent
 * the entire body and now waits for the response) from a connection that
 * was abandoned while the body was still outstanding (the remaining bytes
 * will never arrive).
 *
 * request.content_length holds the number of body bytes not yet handed to
 * the script (it is decremented as each byte is consumed, and set to each
 * chunk's size for chunked bodies); ustream r.data_bytes holds the total
 * body bytes buffered but not yet consumed. The body is complete when
 * everything still expected has already been received - either consumed or
 * still sitting in the read buffer.
 *
 * A chunked body is only parsed as fast as the script consumes it, so a
 * complete body may still sit unparsed in the read buffer, e.g. while the
 * request is deferred or the script stopped reading. Walk the buffered
 * bytes from the current parser position, without consuming anything, and
 * report completeness once the terminal chunk and the end of the trailer
 * section are buffered. The read stream is a single, compacted buffer and
 * the peer's EOF is only seen after everything it sent has been read into
 * it, so the head fragment covers all of the remaining body.
 */
static bool uh_chunked_body_complete(struct client *cl)
{
	struct http_request *r = &cl->request;
	enum chunked_state state = r->transfer_chunked;
	long remaining = r->content_length;
	char *buf, *sep;
	int len;

	buf = ustream_get_read_buf(cl->us, &len);
	if (!buf)
		len = 0;

	while (1) {
		if (state == CHUNKED_TRAILER) {
			sep = find_crlf(buf, len);
			if (!sep)
				return false;

			if (sep == buf)
				return true; /* blank line ends the trailer section */

			len -= sep + 2 - buf;
			buf = sep + 2;
			continue;
		}

		/* outstanding data of the current chunk */
		if (remaining > len)
			return false;

		buf += remaining;
		len -= remaining;

		/* CRLF terminating the data of the previous chunk; malformed
		 * framing fails the request anyway, so do not keep it alive */
		if (state == CHUNKED_NEXT) {
			if (len < 2 || buf[0] != '\r' || buf[1] != '\n')
				return false;

			buf += 2;
			len -= 2;
		}

		sep = find_crlf(buf, len);
		if (!sep)
			return false;

		remaining = parse_chunksize(buf, sep);
		if (remaining < 0)
			return false;

		len -= sep + 2 - buf;
		buf = sep + 2;
		state = remaining ? CHUNKED_NEXT : CHUNKED_TRAILER;
	}
}

static bool uh_client_body_complete(struct client *cl)
{
	struct http_request *r = &cl->request;
	struct ustream *s = cl->us;

	if (r->transfer_chunked)
		return uh_chunked_body_complete(cl);

	return r->content_length <= (int)s->r.data_bytes;
}

void uh_client_notify_state(struct client *cl)
{
	struct ustream *s = cl->us;

	if (!s->write_error && cl->state != CLIENT_STATE_CLEANUP) {
		/*
		 * A peer that closed while the request body was still
		 * outstanding (e.g. headers announcing a Content-Length with
		 * the body never sent) will never deliver the remaining bytes.
		 * The script slot and the connection would otherwise be pinned
		 * until script_timeout expires, so release them here. Only keep
		 * the connection when the full body has actually been received.
		 */
		if (cl->state == CLIENT_STATE_DATA &&
		    uh_client_body_complete(cl))
			return;

		if (!s->eof || s->w.data_bytes)
			return;

#ifdef HAVE_TLS
		if (cl->tls && cl->ssl.conn && cl->ssl.conn->w.data_bytes) {
			cl->ssl.conn->eof = s->eof;
			if (!ustream_write_pending(cl->ssl.conn))
				return;
		}
#endif
	}

	return client_close(cl);
}

static void client_ustream_read_cb(struct ustream *s, int bytes)
{
	struct client *cl = container_of(s, struct client, sfd.stream);

	uh_client_read_cb(cl);
}

static void client_ustream_write_cb(struct ustream *s, int bytes)
{
	struct client *cl = container_of(s, struct client, sfd.stream);

	if (cl->dispatch.write_cb)
		cl->dispatch.write_cb(cl);
}

static void client_notify_state(struct ustream *s)
{
	struct client *cl = container_of(s, struct client, sfd.stream);

	uh_client_notify_state(cl);
}

static void set_addr(struct uh_addr *addr, void *src)
{
	struct sockaddr_in *sin = src;
	struct sockaddr_in6 *sin6 = src;

	addr->family = sin->sin_family;
	if (addr->family == AF_INET) {
		addr->port = ntohs(sin->sin_port);
		memcpy(&addr->in, &sin->sin_addr, sizeof(addr->in));
	} else {
		addr->port = ntohs(sin6->sin6_port);
		memcpy(&addr->in6, &sin6->sin6_addr, sizeof(addr->in6));
	}
}

bool uh_accept_client(int fd, bool tls)
{
	static struct client *next_client;
	struct client *cl;
	unsigned int sl;
	int yes = 1;
	int sfd;
	static int client_id = 0;
	struct sockaddr_in6 addr;

	if (!next_client)
		next_client = calloc(1, sizeof(*next_client));

	cl = next_client;

	sl = sizeof(addr);
	sfd = accept(fd, (struct sockaddr *) &addr, &sl);
	if (sfd < 0)
		return false;

	/* A response is emitted as one write() per header line plus one for the
	 * body, so with Nagle enabled the small final segment of a response on a
	 * REUSED keep-alive connection is held back until the peer acknowledges
	 * the previous one - which its delayed ACK timer puts ~40 ms away. Every
	 * request after the first on a connection pays that. */
	setsockopt(sfd, IPPROTO_TCP, TCP_NODELAY, &yes, sizeof(yes));

	set_addr(&cl->peer_addr, &addr);
	sl = sizeof(addr);
	getsockname(sfd, (struct sockaddr *) &addr, &sl);
	set_addr(&cl->srv_addr, &addr);

	cl->us = &cl->sfd.stream;
	if (tls) {
		uh_tls_client_attach(cl);
	} else {
		cl->us->notify_read = client_ustream_read_cb;
		cl->us->notify_write = client_ustream_write_cb;
		cl->us->notify_state = client_notify_state;
	}

	cl->us->string_data = true;
	ustream_fd_init(&cl->sfd, sfd);

	uh_poll_connection(cl);
	list_add_tail(&cl->list, &clients);

	next_client = NULL;
	n_clients++;
	cl->id = client_id++;
	cl->tls = tls;

	return true;
}

/*
 * Number of script slots currently held by clients sharing the given peer
 * address. A single connection holds at most one slot (cl->script), so this
 * caps how many concurrent script slots one source can take out of the global
 * max_script_requests pool - see uh_invoke_handler().
 */
int uh_source_script_count(const struct uh_addr *addr)
{
	struct client *cl;
	int n = 0;

	list_for_each_entry(cl, &clients, list) {
		if (!cl->script)
			continue;
		if (cl->peer_addr.family != addr->family)
			continue;
		if (cl->peer_addr.family == AF_INET &&
		    memcmp(&cl->peer_addr.in, &addr->in, sizeof(addr->in)))
			continue;
		if (cl->peer_addr.family == AF_INET6 &&
		    memcmp(&cl->peer_addr.in6, &addr->in6, sizeof(addr->in6)))
			continue;
		n++;
	}

	return n;
}

void uh_close_fds(void)
{
	struct client *cl;

	uloop_done();
	uh_close_listen_fds();
	list_for_each_entry(cl, &clients, list) {
		close(cl->sfd.fd.fd);
		if (cl->dispatch.close_fds)
			cl->dispatch.close_fds(cl);
	}
}
