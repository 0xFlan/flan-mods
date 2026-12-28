/*
 * HTTP Server - serves the cached frontend files from the generated file
 * registry and handles the /install route (installs the homescreen app once
 * the cache is complete and shuts the server down).
 */

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>
#include <microhttpd.h>

#include "wkali.h"
#include "http_server.h"
#include "file_registry.h"
#include "inflate.h"
#include "app_installer.h"
#include "webkit_cleaner.h"
#include "simulate_corrupt.h"

/* Defined in main.c. Writes the tile success marker only after /install works. */
extern int installer_write_tile_marker(void);

/* RS 14.42 fork: keep the temporary loopback server same-origin only. The
 * installer page is served from http://127.0.0.1:18183 and uses POST plus the
 * X-WKAL-Action header for state changes. No wildcard CORS is exported. */
#define ACTION_HEADER_VALUE "1"
#define INSTALLER_ORIGIN "http://127.0.0.1:18183"
#define INSTALLER_REFERER_PREFIX "http://127.0.0.1:18183/"

/* Shared flag — set to 0 by a successful /install or /exit, read by the main loop.
 * atomic so the store in a connection thread is visible to the main loop. */
atomic_int http_keep_running = 1;

/* Set to 1 only when /install succeeds so shutdown knows to notify success. */
atomic_int install_completed = 0;

/* Set to 1 by a successful /clear-webkit-data, read by the main loop to
 * re-launch the browser. atomic so the store in a connection thread is
 * visible to the main loop. */
atomic_int webkit_data_cleared = 0;

/* Serializes /install across MHD worker threads. A duplicate request returns
 * 409 and does not touch app files, the registration marker, or tile marker. */
static atomic_int install_in_progress = 0;

/* RS 14.42 fork: accept only the exact PS5 14.42 token. This rejects
 * PlayStation 5/14.420, PlayStation 5/14.42.1, prefixed tokens, other
 * browsers, and missing User-Agent values. There is no desktop preview
 * bypass. */
static int exact_ps5_1442_token(const char *s) {
    static const char token[] = "PlayStation 5/14.42";
    const size_t n = sizeof(token) - 1;
    if (!s) return 0;
    for (const char *p = strstr(s, token); p; p = strstr(p + 1, token)) {
        unsigned char prev = (p == s) ? 0 : (unsigned char)p[-1];
        unsigned char next = (unsigned char)p[n];
        if (prev && (isalnum(prev) || prev == '_')) continue;
        if (isalnum(next) || next == '_') continue;
        if (next == '.' && isdigit((unsigned char)p[n + 1])) continue;
        return 1;
    }
    return 0;
}

static int firmware_supported(struct MHD_Connection *conn) {
    const char *ua = MHD_lookup_connection_value(conn, MHD_HEADER_KIND, "User-Agent");
    return exact_ps5_1442_token(ua);
}

/* /exit is cleanup: allow it on unsupported firmware after the POST/header/
 * origin checks so the installer can stop instead of staying resident. Other
 * action routes still require the exact 14.42 token. */
static int route_firmware_allowed(const char *url, int firmware_ok) {
    if (firmware_ok) return 1;
    return strcmp(url, ROUTE_EXIT) == 0;
}

/* State-changing routes require POST, the per-page action header, and no
 * foreign Origin/Referer. A cross-origin browser page cannot set the custom
 * header without a CORS preflight, and this server grants no CORS. */
static int action_request_allowed(struct MHD_Connection *conn, const char *method) {
    if (strcmp(method, "POST") != 0)
        return 0;
    const char *token = MHD_lookup_connection_value(conn, MHD_HEADER_KIND, "X-WKAL-Action");
    if (!token || strcmp(token, ACTION_HEADER_VALUE) != 0)
        return 0;
    const char *origin = MHD_lookup_connection_value(conn, MHD_HEADER_KIND, "Origin");
    if (origin && strcmp(origin, INSTALLER_ORIGIN) != 0)
        return 0;
    const char *referer = MHD_lookup_connection_value(conn, MHD_HEADER_KIND, "Referer");
    if (referer && strncmp(referer, INSTALLER_REFERER_PREFIX,
                           sizeof(INSTALLER_REFERER_PREFIX) - 1) != 0)
        return 0;
    return 1;
}

static int is_action_route(const char *url) {
    return strcmp(url, ROUTE_INSTALL) == 0 || strcmp(url, ROUTE_EXIT) == 0 ||
           strcmp(url, ROUTE_CLEAR_WEBKIT_DATA) == 0;
}

static void queue_plain_response(struct MHD_Connection *conn, int status,
                                 const char *body) {
    struct MHD_Response *resp = MHD_create_response_from_buffer(
        strlen(body), (void *)body, MHD_RESPMEM_PERSISTENT);
    if (!resp)
        return;
    MHD_add_response_header(resp, "Content-Type", "text/plain");
    MHD_queue_response(conn, status, resp);
    MHD_destroy_response(resp);
}

static const FileEntry *registry_lookup(const char *url) {
    if (strcmp(url, ROUTE_INDEX) == 0)
        return file_registry_find(ROUTE_INDEX_HTML);
    return file_registry_find(url);
}

enum MHD_Result http_on_request(void *cls, struct MHD_Connection *conn,
                                const char *url, const char *method,
                                const char *version, const char *upload_data,
                                size_t *upload_data_size, void **con_cls) {

    (void)cls;
    (void)version;
    (void)upload_data;
    (void)upload_data_size;

    /* ── Initial call for a new request ────────────────────── */
    if (*con_cls == NULL) {
        *con_cls = (void *)1;
        return MHD_YES;
    }

    int action_route = is_action_route(url);
    int firmware_ok = firmware_supported(conn);
    if (action_route && !action_request_allowed(conn, method)) {
        queue_plain_response(conn, MHD_HTTP_METHOD_NOT_ALLOWED,
                             "405 Method Not Allowed\n");
        return MHD_YES;
    }
    if (action_route && !route_firmware_allowed(url, firmware_ok)) {
        queue_plain_response(conn, MHD_HTTP_FORBIDDEN, "403 Forbidden\n");
        return MHD_YES;
    }
    if (!action_route && strcmp(method, "GET") != 0 &&
        strcmp(method, "HEAD") != 0) {
        queue_plain_response(conn, MHD_HTTP_METHOD_NOT_ALLOWED,
                             "405 Method Not Allowed\n");
        return MHD_YES;
    }

    struct MHD_Response *resp = NULL;
    int http_status = MHD_HTTP_OK;
    const FileEntry *entry = registry_lookup(url);
    int entry_page = strcmp(url, ROUTE_INDEX) == 0 || strcmp(url, ROUTE_INDEX_HTML) == 0;
    /* The entry page stays reachable so the browser can show its unsupported
     * message. Cache manifests and every cached app asset require the exact
     * PS5 14.42 User-Agent token. */
    int cache_allowed = firmware_ok;
    if (!firmware_ok && !entry_page && entry != NULL) {
        queue_plain_response(conn, MHD_HTTP_FORBIDDEN, "403 Forbidden\n");
        return MHD_YES;
    }

    if (strcmp(url, ROUTE_INSTALL) == 0) {
        /* Called by the installer page once the AppCache is fully cached. The
         * homescreen app is only installed/updated now — never on startup —
         * so a shortcut is never created for a partial cache. On failure the
         * server stays up and the page tells the user to re-run the installer. */
        if (atomic_exchange(&install_in_progress, 1) != 0) {
            queue_plain_response(conn, MHD_HTTP_CONFLICT,
                                 "409 Install already in progress\n");
            return MHD_YES;
        }
        int install_err = installer_install_app_if_needed();
        int marker_err = 0;
        if (install_err == 0) {
            marker_err = installer_write_tile_marker();
        }
        if (install_err == 0 && marker_err == 0) {
            installer_log("[WKALI] App installed and tile marker written. Stopping server...\n");
            resp = MHD_create_response_from_buffer(strlen("OK"), (void *)"OK",
                                                   MHD_RESPMEM_PERSISTENT);
            MHD_add_response_header(resp, "Content-Type", "text/plain");
            http_status = MHD_HTTP_OK;
            atomic_store(&install_completed, 1);
            atomic_store(&http_keep_running, 0);
        } else {
            if (install_err == 0 && marker_err != 0) {
                installer_log("[WKALI] Tile marker write failed after app install. Staying up.\n");
            } else {
                installer_log("[WKALI] App install failed (%d). Staying up.\n", install_err);
            }
            const char *fail = "Install failed";
            resp = MHD_create_response_from_buffer(strlen(fail), (void *)fail,
                                                   MHD_RESPMEM_PERSISTENT);
            MHD_add_response_header(resp, "Content-Type", "text/plain");
            http_status = MHD_HTTP_INTERNAL_SERVER_ERROR;
        }
        atomic_store(&install_in_progress, 0);
    } else if (strcmp(url, ROUTE_EXIT) == 0) {
        installer_log("[WKALI] Exit requested by client. Stopping server...\n");
        resp = MHD_create_response_from_buffer(2, (void *)"OK",
                                               MHD_RESPMEM_PERSISTENT);
        MHD_add_response_header(resp, "Content-Type", "text/plain");
        http_status = MHD_HTTP_OK;
        atomic_store(&http_keep_running, 0);
    } else if (strcmp(url, ROUTE_VERSION) == 0) {
        resp = MHD_create_response_from_buffer(strlen(WKAL_FULL_VERSION),
                                               (void *)WKAL_FULL_VERSION,
                                               MHD_RESPMEM_PERSISTENT);
        MHD_add_response_header(resp, "Content-Type", "text/plain");
        extern int sceUserServiceGetForegroundUser(int *);
        int uid = -1;
        if (sceUserServiceGetForegroundUser(&uid) == 0 && uid > 0) {
            char uid_hdr[32];
            snprintf(uid_hdr, sizeof(uid_hdr), "%08x", (unsigned int)uid);
            MHD_add_response_header(resp, "X-User-Id", uid_hdr);
        }
    } else if (strcmp(url, "/logs") == 0) {
        const char *pos_str = MHD_lookup_connection_value(conn, MHD_GET_ARGUMENT_KIND, "pos");
        size_t pos = 0;
        if (pos_str) pos = (size_t)strtoull(pos_str, NULL, 10);

        char *logs = malloc(16384 + 64);
        if (logs) {
            size_t copied = installer_wait_logs(&pos, logs, 16384);
            /* Append the new pos as an HTTP header so the client knows */
            resp = MHD_create_response_from_buffer(copied, (void *)logs, MHD_RESPMEM_MUST_FREE);
            char pos_hdr[64];
            snprintf(pos_hdr, sizeof(pos_hdr), "%zu", pos);
            MHD_add_response_header(resp, "X-Log-Pos", pos_hdr);
            MHD_add_response_header(resp, "Content-Type", "text/plain");
        } else {
            const char *oom = "500 Internal Server Error\n";
            resp = MHD_create_response_from_buffer(strlen(oom), (void *)oom, MHD_RESPMEM_PERSISTENT);
        }
    } else if (strcmp(url, ROUTE_CLEAR_WEBKIT_DATA) == 0) {
        int err = installer_clear_webkit_data();
        if (err == 0) {
            installer_log("[WKALI] WebKit data cleared successfully. Will re-launch browser.\n");
            simulate_on_clear_success();
            resp = MHD_create_response_from_buffer(2, (void *)"OK",
                                                   MHD_RESPMEM_PERSISTENT);
            MHD_add_response_header(resp, "Content-Type", "text/plain");
            http_status = MHD_HTTP_OK;
            atomic_store(&webkit_data_cleared, 1);
        } else {
            installer_log("[WKALI] WebKit data clear failed.\n");
            const char *fail = "Clear failed";
            resp = MHD_create_response_from_buffer(strlen(fail), (void *)fail,
                                                   MHD_RESPMEM_PERSISTENT);
            MHD_add_response_header(resp, "Content-Type", "text/plain");
            http_status = MHD_HTTP_INTERNAL_SERVER_ERROR;
        }
    } else {
        if (entry) {
            /* Keep repeated root requests and log polling out of the on-screen
             * log; retain /index.html to show its explicit cache download. */
            if (strcmp(url, ROUTE_INDEX) != 0 && strcmp(url, "/logs") != 0) {
                installer_log("[HTTP] Serving %s (size: %u)\n", url, entry->size);
            }
            void *payload = (void *)entry->data;
            size_t payload_size = entry->size;
            enum MHD_ResponseMemoryMode mem_mode = MHD_RESPMEM_PERSISTENT;
            unsigned char *decompressed = NULL;

            if (entry->compressed) {
                /* Inflate the raw-DEFLATE blob (installer/common/inflate.c, vendored puff)
                 * into a fresh heap buffer; MHD frees it with MUST_FREE. */
                decompressed = malloc(entry->orig_size + 1);
                if (!decompressed) {
                    const char *oom = "503 Out of Memory\n";
                    resp = MHD_create_response_from_buffer(strlen(oom),
                                                           (void *)oom,
                                                           MHD_RESPMEM_PERSISTENT);
                    MHD_add_response_header(resp, "Content-Type", "text/plain");
                    http_status = MHD_HTTP_SERVICE_UNAVAILABLE;
                    enum MHD_Result ret = MHD_queue_response(conn, http_status, resp);
                    MHD_destroy_response(resp);
                    return ret;
                }
                unsigned long destlen = entry->orig_size;
                unsigned long sourcelen = entry->size;
                int err = puff(decompressed, &destlen, entry->data, &sourcelen);
                if (err != 0) {
                    free(decompressed);
                    const char *bad = "500 Inflate Error\n";
                    resp = MHD_create_response_from_buffer(strlen(bad),
                                                           (void *)bad,
                                                           MHD_RESPMEM_PERSISTENT);
                    MHD_add_response_header(resp, "Content-Type", "text/plain");
                    http_status = MHD_HTTP_INTERNAL_SERVER_ERROR;
                    enum MHD_Result ret = MHD_queue_response(conn, http_status, resp);
                    MHD_destroy_response(resp);
                    return ret;
                }
                decompressed[destlen] = '\0';
                payload = decompressed;
                payload_size = destlen;
                mem_mode = MHD_RESPMEM_MUST_FREE;
            }


            /* Test simulation hook (no-op unless compiled with SIMULATE=1|2) */
            simulate_corrupt_manifest(url, &payload, &payload_size, &mem_mode);

            /* Removing the manifest attribute stops AppCache from starting
             * on unsupported firmwares. */
            if (entry_page && !cache_allowed) {
                char *copy = malloc(payload_size + 64);
                if (!copy) {
                    if (mem_mode == MHD_RESPMEM_MUST_FREE) free(payload);
                    return MHD_NO;
                }
                memcpy(copy, payload, payload_size);
                copy[payload_size] = '\0';
                if (mem_mode == MHD_RESPMEM_MUST_FREE) free(payload);
                payload = copy;
                mem_mode = MHD_RESPMEM_MUST_FREE;
                char *attribute = strstr(copy, " manifest=\"/cache.appcache\"");
                if (attribute) memset(attribute, ' ', strlen(" manifest=\"/cache.appcache\""));
            }

            resp = MHD_create_response_from_buffer(payload_size, payload,
                                                   mem_mode);
            MHD_add_response_header(resp, "Content-Type", entry->content_type);
            if (strcmp(url, ROUTE_CACHE_MANIFEST) == 0 ||
                strstr(entry->content_type, "text/html") != NULL) {
                MHD_add_response_header(resp, "Cache-Control",
                                        "no-cache, must-revalidate");
            }
        } else {
            const char *not_found = "404 Not Found\n";
            resp = MHD_create_response_from_buffer(strlen(not_found),
                                                   (void *)not_found,
                                                   MHD_RESPMEM_PERSISTENT);
            MHD_add_response_header(resp, "Content-Type", "text/plain");
            http_status = MHD_HTTP_NOT_FOUND;
        }
    }

    if (!resp)
        return MHD_NO;

    enum MHD_Result ret = MHD_queue_response(conn, http_status, resp);
    MHD_destroy_response(resp);

    return ret;
}
