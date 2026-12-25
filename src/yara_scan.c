/**
 * @file yara_scan.c
 * @brief Signed YARA rules, compiled once with libyara and matched against in-memory file images.
 */
#include "yara_scan.h"
#include "logger.h"
#include "rules_loader.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <yara.h>

#define YARA_SCAN_TIMEOUT_S 10

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static bool g_loaded;
static bootle_error_t g_err;
static YR_RULES *g_rules; /* NULL with g_err OK: no rules file */

static const char *meta_string(const YR_RULE *rule, const char *name) {
    const YR_META *meta;
    yr_rule_metas_foreach(rule, meta) {
        if (meta->type == META_TYPE_STRING && strcmp(meta->identifier, name) == 0) return meta->string;
    }
    return NULL;
}

static void compile_error(int level, const char *file, int line, const YR_RULE *rule, const char *msg, void *user) {
    (void)file;
    (void)rule;
    LOG_ERROR("%s:%d: YARA %s: %s", (const char *)user, line, level == YARA_ERROR_LEVEL_ERROR ? "error" : "warning",
              msg);
}

static bootle_error_t load(void) {
    char *src = NULL;
    size_t len = 0;
    char path[512];
    bootle_error_t err = rules_read_signed(YARA_RULES_FILE, &src, &len, path, sizeof(path));
    if (err == BOOTLE_ERR_NOT_FOUND) return BOOTLE_OK;
    if (err != BOOTLE_OK) return err;
    int version = rules_yara_version(src, len);
    if (version < RULES_MIN_VERSION) {
        LOG_ERROR("YARA rules '%s' have version %d, below the minimum %d; refusing rolled-back rules", path, version,
                  RULES_MIN_VERSION);
        free(src);
        return BOOTLE_ERR_CORRUPT_DATA;
    }

    YR_COMPILER *c = NULL;
    err = BOOTLE_ERR_CORRUPT_DATA;
    if (yr_initialize() != ERROR_SUCCESS || yr_compiler_create(&c) != ERROR_SUCCESS) {
        err = BOOTLE_ERR_OUT_OF_MEMORY;
    } else {
        yr_compiler_set_callback(c, compile_error, path);
        if (yr_compiler_add_string(c, src, NULL) == 0 && yr_compiler_get_rules(c, &g_rules) == ERROR_SUCCESS) {
            err = BOOTLE_OK;
        }
        yr_compiler_destroy(c);
    }
    free(src);

    int n = 0;
    const YR_RULE *rule;
    if (err == BOOTLE_OK) yr_rules_foreach(g_rules, rule) {
        const char *sev = meta_string(rule, "severity");
        if (!sev || rules_severity_level(sev) < 0 || !meta_string(rule, "description")) {
            LOG_ERROR("YARA rule '%s' in %s needs string metas severity (INFO..CRITICAL) and description",
                      rule->identifier, path);
            err = BOOTLE_ERR_CORRUPT_DATA;
        }
        n++;
    }
    if (err != BOOTLE_OK) {
        if (g_rules) yr_rules_destroy(g_rules);
        g_rules = NULL;
        LOG_ERROR("Refusing YARA rules '%s'", path);
        return err;
    }
    LOG_INFO("Loaded %d signed YARA rules from %s", n, path);
    return BOOTLE_OK;
}

typedef struct {
    yara_match_t *out;
    int max;
    int count;
} scan_ctx_t;

static int on_match(YR_SCAN_CONTEXT *context, int message, void *data, void *user) {
    (void)context;
    if (message != CALLBACK_MSG_RULE_MATCHING) return CALLBACK_CONTINUE;
    scan_ctx_t *ctx = user;
    if (ctx->count >= ctx->max) return CALLBACK_ABORT;
    const YR_RULE *rule = data;
    yara_match_t *m = &ctx->out[ctx->count++];
    snprintf(m->rule, sizeof(m->rule), "%s", rule->identifier);
    snprintf(m->description, sizeof(m->description), "%s", meta_string(rule, "description")); // validated at load
    m->severity = (bootle_severity_t)rules_severity_level(meta_string(rule, "severity"));
    return CALLBACK_CONTINUE;
}

static bootle_error_t get_rules(YR_RULES **rules) {
    pthread_mutex_lock(&g_lock);
    if (!g_loaded) {
        g_err = load();
        g_loaded = true;
    }
    bootle_error_t err = g_err;
    *rules = g_rules;
    pthread_mutex_unlock(&g_lock);
    return err;
}

bootle_error_t yara_rules_status(void) {
    YR_RULES *rules;
    return get_rules(&rules);
}

static bootle_error_t scan(const uint8_t *buf, size_t len, const char *path, yara_match_t *out, int max, int *count) {
    if ((!buf && !path) || !out || max <= 0 || !count) return BOOTLE_ERR_INVALID_ARG;
    *count = 0;
    YR_RULES *rules;
    bootle_error_t err = get_rules(&rules);
    if (err != BOOTLE_OK || !rules) return err;

    scan_ctx_t ctx = { out, max, 0 };
    // The buffer is our own memory: libyara's process-wide SIGBUS handler is for mapped files, and would race between threads.
    int rc = path ? yr_rules_scan_file(rules, path, SCAN_FLAGS_FAST_MODE, on_match, &ctx, YARA_SCAN_TIMEOUT_S)
                  : yr_rules_scan_mem(rules, buf, len, SCAN_FLAGS_FAST_MODE | SCAN_FLAGS_NO_TRYCATCH, on_match, &ctx, YARA_SCAN_TIMEOUT_S);
    *count = ctx.count;
    if (rc != ERROR_SUCCESS && rc != ERROR_CALLBACK_ERROR) {
        LOG_WARN("YARA scan stopped early (libyara error %d)", rc);
        return BOOTLE_ERR_GENERIC;
    }
    return BOOTLE_OK;
}

bootle_error_t yara_scan_buffer(const uint8_t *buf, size_t len, yara_match_t *out, int max, int *count) {
    return buf ? scan(buf, len, NULL, out, max, count) : BOOTLE_ERR_INVALID_ARG;
}

bootle_error_t yara_scan_file(const char *path, yara_match_t *out, int max, int *count) {
    return path ? scan(NULL, 0, path, out, max, count) : BOOTLE_ERR_INVALID_ARG;
}

void yara_scan_reset(void) {
    pthread_mutex_lock(&g_lock);
    if (g_rules) yr_rules_destroy(g_rules);
    g_rules = NULL;
    g_loaded = false;
    pthread_mutex_unlock(&g_lock);
}
