/*
 * PS5 Homescreen App Installer shared by WebKit installers.
 * Based on the original implementation in ftpsrv by John Törnblom.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "app_installer.h"
#include "installer_support.h"
#include "installer_config.h"
#include <ps5/kernel.h>

#define INCASSET(name, file)                                                   \
  __asm__(".section .rodata\n"                                                 \
          ".global " #name "\n"                                                \
          ".global " #name "_end\n"                                            \
          ".global " #name "_size\n"                                           \
          ".align 16\n" #name ":\n"                                            \
          ".incbin \"" file "\"\n" #name "_end:\n" #name "_size:\n"            \
          ".quad " #name "_end - " #name "\n"                                  \
          ".previous\n");                                                      \
  extern const uint8_t name[];                                                 \
  extern const size_t name##_size;

INCASSET(param_json, INSTALLER_PARAM_JSON);
INCASSET(icon0_png, INSTALLER_ICON0_PNG);

int sceAppInstUtilInitialize(void);
int sceAppInstUtilTerminate(void);
int sceAppInstUtilAppInstallAll(void *);
int sceAppInstUtilAppUnInstall(const char *);

/* Path buffers below are built as /user/app/<title_id>/... — title IDs are
 * fixed 9-char strings, so 256 bytes can never truncate. This guard keeps
 * it that way if INSTALLER_TITLE_ID is ever changed. */
_Static_assert(sizeof(INSTALLER_TITLE_ID) <= 16, "INSTALLER_TITLE_ID too long for path buffers");

static int mkdir_p(const char *path, mode_t mode) {
  char tmp[256];
  snprintf(tmp, sizeof(tmp), "%s", path);
  size_t len = strlen(tmp);
  if (len == 0)
    return 0;
  if (tmp[len - 1] == '/')
    tmp[len - 1] = '\0';
  for (char *p = tmp + 1; *p; p++) {
    if (*p == '/') {
      *p = '\0';
      if (mkdir(tmp, mode) != 0 && errno != EEXIST) {
        return -1;
      }
      *p = '/';
    }
  }
  if (mkdir(tmp, mode) != 0 && errno != EEXIST) {
    return -1;
  }
  return 0;
}

static int install_file(const char *path, const uint8_t *data, size_t size) {
  FILE *f;
  if (!(f = fopen(path, "wb"))) {
    return -1;
  }
  if (fwrite(data, size, 1, f) != 1) {
    fclose(f);
    return -1;
  }
  fclose(f);
  return 0;
}

static int install_app(const char *title_id, const char *dir) {
  int (*sceAppInstUtilAppInstallTitleDir)(const char *, const char *, void *) =
      0;
  const char *nid = "Wudg3Xe3heE";
  uint32_t handle;

  if (!kernel_dynlib_handle(-1, "libSceAppInstUtil.sprx", &handle)) {
    sceAppInstUtilAppInstallTitleDir =
        (void *)kernel_dynlib_resolve(-1, handle, nid);
  }

  if (sceAppInstUtilAppInstallTitleDir) {
    return sceAppInstUtilAppInstallTitleDir(title_id, dir, 0);
  }

  return sceAppInstUtilAppInstallAll(0);
}

static int needs_update(const char *path, const uint8_t *expected_data,
                        size_t expected_size) {
  struct stat st;
  if (stat(path, &st) != 0)
    return 1;
  if ((size_t)st.st_size != expected_size)
    return 1;

  FILE *f = fopen(path, "rb");
  if (!f)
    return 1;

  uint8_t *buf = malloc(expected_size);
  if (!buf) {
    fclose(f);
    return 1;
  }

  if (fread(buf, 1, expected_size, f) != expected_size) {
    free(buf);
    fclose(f);
    return 1;
  }
  fclose(f);

  int mismatch = memcmp(buf, expected_data, expected_size);
  free(buf);

  return mismatch != 0;
}

static const char registered_marker_text[] = INSTALLER_TITLE_ID "\n";

/* True only when the marker at `path` exists, is a regular non-symlink file,
 * and has the exact expected content. Self-created app files do not satisfy
 * this. */
static int marker_file_matches(const char *path) {
  struct stat st;
  const int fd = open(path, O_RDONLY | O_NOFOLLOW);
  if (fd < 0)
    return 0;
  const size_t want = sizeof(registered_marker_text) - 1;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
      (uint64_t)st.st_size != (uint64_t)want) {
    close(fd);
    return 0;
  }
  char buf[sizeof(registered_marker_text)];
  size_t got = 0;
  while (got < want) {
    ssize_t n = read(fd, buf + got, want - got);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0)
      break;
    got += (size_t)n;
  }
  close(fd);
  return got == want && memcmp(buf, registered_marker_text, want) == 0;
}

static int registered_marker_ok(void) {
  return marker_file_matches(INSTALLER_REGISTERED_MARKER);
}

static int marker_parent_dir(const char *path, char *out, size_t out_size) {
  const char *slash = strrchr(path, '/');
  if (!slash || slash == path)
    return -1;
  size_t len = (size_t)(slash - path);
  if (len == 0 || len >= out_size)
    return -1;
  memcpy(out, path, len);
  out[len] = '\0';
  return 0;
}

static atomic_uint registered_marker_tmp_seq = 0;

static int write_registered_marker(void) {
  char dir[192];
  char tmp[256];
  int fd = -1;
  if (marker_parent_dir(INSTALLER_REGISTERED_MARKER, dir, sizeof(dir)) != 0 ||
      mkdir_p(dir, 0755) != 0) {
    installer_log(INSTALLER_LOG_PREFIX
                  " Failed to prepare registration marker directory (errno: %d)\n",
                  errno);
    return -1;
  }
  /* Unique per-call temp name. Never unlink another caller's temp file. */
  for (unsigned int attempt = 0; attempt < 64; attempt++) {
    unsigned int seq = atomic_fetch_add(&registered_marker_tmp_seq, 1u) + 1u;
    int n = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld.%u",
                     INSTALLER_REGISTERED_MARKER, (long)getpid(), seq);
    if (n <= 0 || (size_t)n >= sizeof(tmp)) {
      installer_log(INSTALLER_LOG_PREFIX
                    " Registration marker temp path too long\n");
      return -1;
    }
    fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0644);
    if (fd >= 0)
      break;
    if (errno != EEXIST) {
      installer_log(INSTALLER_LOG_PREFIX
                    " Failed to create registration marker temp file (errno: %d)\n",
                    errno);
      return -1;
    }
  }
  if (fd < 0) {
    installer_log(INSTALLER_LOG_PREFIX
                  " Could not create a unique registration marker temp file (errno: %d)\n",
                  errno);
    return -1;
  }
  const size_t size = sizeof(registered_marker_text) - 1;
  size_t offset = 0;
  int failed = 0;
  while (offset < size) {
    ssize_t written = write(fd, registered_marker_text + offset, size - offset);
    if (written < 0 && errno == EINTR)
      continue;
    if (written <= 0) {
      failed = 1;
      break;
    }
    offset += (size_t)written;
  }
  if (fsync(fd) != 0)
    failed = 1;
  if (close(fd) != 0)
    failed = 1;
  if (failed || offset != size) {
    installer_log(INSTALLER_LOG_PREFIX
                  " Failed writing registration marker (%zu/%zu bytes)\n",
                  offset, size);
    (void)unlink(tmp);
    return -1;
  }
  if (!marker_file_matches(tmp)) {
    installer_log(INSTALLER_LOG_PREFIX
                  " Registration marker temp verification failed\n");
    (void)unlink(tmp);
    return -1;
  }
  if (rename(tmp, INSTALLER_REGISTERED_MARKER) != 0) {
    installer_log(INSTALLER_LOG_PREFIX
                  " Failed to rename registration marker (errno: %d)\n", errno);
    (void)unlink(tmp);
    return -1;
  }
  if (!marker_file_matches(INSTALLER_REGISTERED_MARKER)) {
    installer_log(INSTALLER_LOG_PREFIX
                  " Registration marker verification failed after rename\n");
    return -1;
  }
  installer_log(INSTALLER_LOG_PREFIX " App registration marker saved: %s\n",
                INSTALLER_REGISTERED_MARKER);
  return 0;
}

/* Remove any existing registration proof before changing app files. If the
 * update then fails, the next /install sees no marker and must call
 * install_app() again instead of trusting a stale marker. */
static int invalidate_registered_marker(void) {
  if (unlink(INSTALLER_REGISTERED_MARKER) != 0 && errno != ENOENT) {
    installer_log(INSTALLER_LOG_PREFIX
                  " Failed to invalidate registration marker (errno: %d)\n",
                  errno);
    return -1;
  }
  return 0;
}

/* A retry must register the app again when files exist but the marker is
 * missing (for example after an earlier install_app failure). */
static int app_registration_needed(int update_needed, int marker_valid) {
  return update_needed || !marker_valid;
}

int installer_install_app_if_needed(void) {
  const char *title_id = INSTALLER_TITLE_ID;
  char base_dir[256];
  char param_path[256];
  char icon_path[256];

  snprintf(base_dir, sizeof(base_dir), "/user/app/%s", title_id);
  snprintf(param_path, sizeof(param_path), "/user/app/%s/sce_sys/param.json",
           title_id);
  snprintf(icon_path, sizeof(icon_path), "/user/app/%s/sce_sys/icon0.png",
           title_id);

  int update_needed = 0;
  struct stat st;
  if (stat(base_dir, &st) != 0) {
    update_needed = 1;
  } else {
    if (needs_update(param_path, param_json, param_json_size))
      update_needed = 1;
    if (needs_update(icon_path, icon0_png, icon0_png_size))
      update_needed = 1;
  }
  int marker_valid = registered_marker_ok();

  if (!app_registration_needed(update_needed, marker_valid)) {
    return 0; /* Installed, registered, and up to date */
  }

  if (update_needed && stat(base_dir, &st) == 0) {
    installer_log(INSTALLER_LOG_PREFIX " Updating existing app launcher (%s)...\n", title_id);
    installer_notify("Updating " INSTALLER_APP_NAME " App...");
  } else if (update_needed) {
    installer_log(INSTALLER_LOG_PREFIX " Installing browser launcher app (%s)...\n", title_id);
    installer_notify("Installing " INSTALLER_APP_NAME " App...");
  } else {
    installer_log(INSTALLER_LOG_PREFIX
                  " Registering existing launcher files (%s); marker missing...\n",
                  title_id);
    installer_notify("Registering " INSTALLER_APP_NAME " App...");
  }

  int err;
  if ((err = sceAppInstUtilInitialize())) {
    installer_log(INSTALLER_LOG_PREFIX " sceAppInstUtilInitialize: error 0x%08X\n", err);
    return -1;
  }

  /* Invalidate the old proof before writing changed app files or retrying
   * install_app(). A failed update must force the next /install to call
   * install_app() again. */
  if (update_needed && invalidate_registered_marker() != 0) {
    sceAppInstUtilTerminate();
    return -1;
  }

  if (update_needed) {
    char sce_sys_dir[256];
    snprintf(sce_sys_dir, sizeof(sce_sys_dir), "/user/app/%s/sce_sys", title_id);
    if (mkdir_p(sce_sys_dir, 0755) != 0) {
      installer_log(INSTALLER_LOG_PREFIX " Failed to create app dir: %s (errno: %d)\n",
                sce_sys_dir, errno);
      sceAppInstUtilTerminate();
      return -1;
    }

    if (install_file(param_path, param_json, param_json_size)) {
      installer_log(INSTALLER_LOG_PREFIX " Failed to install param.json\n");
      sceAppInstUtilTerminate();
      return -1;
    }

    if (install_file(icon_path, icon0_png, icon0_png_size)) {
      installer_log(INSTALLER_LOG_PREFIX " Failed to install icon0.png\n");
      sceAppInstUtilTerminate();
      return -1;
    }
  }

  if ((err = install_app(title_id, "/user/app/"))) {
    installer_log(INSTALLER_LOG_PREFIX " install_app: error 0x%08X\n", err);
    sceAppInstUtilTerminate();
    return -1;
  }

  /* Only a successful install_app() call may create the registration marker. */
  if (write_registered_marker() != 0) {
    installer_log(INSTALLER_LOG_PREFIX
                  " Failed to save registration marker after install_app\n");
    sceAppInstUtilTerminate();
    return -1;
  }

  installer_log(INSTALLER_LOG_PREFIX " Launcher app installed successfully.\n");
  installer_notify(INSTALLER_APP_NAME " App Ready!");

  sceAppInstUtilTerminate();
  return 0;
}
