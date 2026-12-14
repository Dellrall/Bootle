/**
 * @file quarantine.h
 * @brief Exports flagged files into a password-protected ZIP so they can be analysed elsewhere without running.
 *
 * Industry convention: stored (uncompressed) entries, ZipCrypto, password "infected". The password only stops
 * antivirus from deleting the samples and stops a file manager from opening them by accident; it is not secrecy.
 * Each entry ends in ".malware" and is stored with mode 0400; the finished ZIP itself is 0400.
 */
#ifndef BOOTLE_QUARANTINE_H
#define BOOTLE_QUARANTINE_H

#include "bootle.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define QUARANTINE_PASSWORD  "infected"
#define QUARANTINE_MAX_ITEM  (512ull * 1024 * 1024)  /* larger files are truncated to this many bytes */
#define QUARANTINE_MAX_FILES 320

typedef struct quarantine quarantine_t;

/* dir must already exist; the ZIP is created there on the first successful add. NULL on out of memory. */
quarantine_t *quarantine_open(const char *dir);

/* Adds up to max_bytes of path as "<prefix>/<name>.malware".
 * root non-NULL: path must resolve (symlinks followed) inside root, and name is the path relative to root;
 * root NULL: name is the basename (used for raw devices). The same name is added once; repeats return BOOTLE_OK.
 * Returns BOOTLE_ERR_PERMISSION_DENIED when path escapes root, BOOTLE_ERR_IO on read/write failure. */
bootle_error_t quarantine_add(quarantine_t *q, const char *prefix, const char *root, const char *path, uint64_t max_bytes);

/* Resolves path (symlinks followed) into resolved[PATH_MAX] and checks it stays inside root (root NULL: no check);
 * rel points into resolved: the part below root, or the basename. BOOTLE_ERR_PERMISSION_DENIED when path escapes. */
bootle_error_t quarantine_resolve_inside(const char *root, const char *path, char *resolved, const char **rel);

/* Writes the ZIP directory, makes the file 0400 and frees q. zip_path receives the ZIP's path, or "" when nothing
 * was added. Returns the number of files exported, or -1 when the ZIP could not be finished. */
int quarantine_close(quarantine_t *q, char *zip_path, size_t zip_path_len);

#ifdef __cplusplus
}
#endif

#endif /* BOOTLE_QUARANTINE_H */
