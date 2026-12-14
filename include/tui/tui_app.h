/**
 * @file tui_app.h
 * @brief Main TUI application runner and event loop for Bootle.
 */
#ifndef BOOTLE_TUI_APP_H
#define BOOTLE_TUI_APP_H

#include "bootle.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Run the interactive TUI application loop.
 * @param ctx Global bootle execution context.
 * @return 0 on normal exit, non-zero on error.
 */
int tui_app_run(bootle_context_t *ctx);

#ifdef __cplusplus
}
#endif

#endif /* BOOTLE_TUI_APP_H */
