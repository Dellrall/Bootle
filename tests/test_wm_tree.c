/**
 * @file test_wm_tree.c
 * @brief Unit tests for the Binary Space Partitioning (BSP) window manager tree.
 */
#include "test_framework.h"
#include "tui/wm.h"
#include "tui/pane.h"
#include <stdlib.h>

static void test_wm_tree_creation(void) {
    TEST_START("test_wm_tree_creation");
    wm_tree_t *tree = wm_tree_create_default(100, 40);
    ASSERT_TRUE(tree != NULL, "Tree must be successfully created");
    ASSERT_TRUE(tree->root != NULL, "Root node must not be NULL");
    ASSERT_TRUE(tree->focused_leaf != NULL, "Focused leaf must not be NULL");
    ASSERT_INT_EQ(tree->focused_leaf->pane_type, PANE_STORAGE_DEVICES, "Default focused pane is Storage Devices");
    ASSERT_TRUE(tree->zoomed_leaf == NULL, "Zoomed leaf is initially NULL");

    wm_tree_destroy(tree);
    TEST_PASS("test_wm_tree_creation");
}

static void test_wm_tree_simple(void) {
    TEST_START("test_wm_tree_simple");
    wm_tree_t *tree = wm_tree_create_simple(100, 40);
    ASSERT_TRUE(tree && tree->root && tree->root->type == NODE_SPLIT, "Simple tree is one split");
    ASSERT_INT_EQ(tree->root->left->pane_type, PANE_STORAGE_DEVICES, "Storage on the left");
    ASSERT_INT_EQ(tree->root->right->pane_type, PANE_THREAT_INSPECTOR, "Threat inspector on the right");
    ASSERT_TRUE(tree->focused_leaf == tree->root->left, "Storage has focus");
    wm_tree_destroy(tree);
    TEST_PASS("test_wm_tree_simple");
}

static void test_wm_splits_and_zoom(void) {
    TEST_START("test_wm_splits_and_zoom");
    wm_tree_t *tree = wm_tree_create_default(120, 50);

    // Test Zoom
    wm_toggle_zoom(tree);
    ASSERT_TRUE(tree->zoomed_leaf != NULL, "Zoomed leaf must be active");
    ASSERT_INT_EQ(tree->zoomed_leaf->w, 120, "Zoomed leaf width must occupy full workspace");

    wm_toggle_zoom(tree);
    ASSERT_TRUE(tree->zoomed_leaf == NULL, "Zoomed leaf must be cleared after second toggle");

    // Test Split
    bool split_ok = wm_split_focused(tree, SPLIT_HORIZONTAL, PANE_PERSISTENCE);
    ASSERT_TRUE(split_ok, "Splitting focused pane must succeed");
    ASSERT_INT_EQ(tree->focused_leaf->pane_type, PANE_PERSISTENCE, "New focused pane must be Persistence");

    // Test Split Ratio Adjust
    float prev_ratio = tree->focused_leaf->parent->split_ratio;
    wm_adjust_split_ratio(tree, 0.10f);
    ASSERT_TRUE(tree->focused_leaf->parent->split_ratio > prev_ratio, "Split ratio must increase");

    // Test Close
    bool close_ok = wm_close_focused(tree);
    ASSERT_TRUE(close_ok, "Closing focused pane must succeed");

    wm_tree_destroy(tree);
    TEST_PASS("test_wm_splits_and_zoom");
}

static void test_wm_find_leaf_at(void) {
    TEST_START("test_wm_find_leaf_at");
    wm_tree_t *tree = wm_tree_create_default(100, 40);

    wm_node_t *node = wm_find_leaf_at(tree->root, 5, 5);
    ASSERT_TRUE(node != NULL, "Must find leaf at top-left quadrant (5, 5)");
    ASSERT_INT_EQ(node->type, NODE_LEAF, "Found node must be a LEAF");

    wm_tree_destroy(tree);
    TEST_PASS("test_wm_find_leaf_at");
}

static void test_wm_zoom_follows_focus(void) {
    TEST_START("test_wm_zoom_follows_focus");
    wm_tree_t *tree = wm_tree_create_default(100, 40);
    wm_toggle_zoom(tree);
    wm_focus_next(tree);
    ASSERT_TRUE(tree->zoomed_leaf == tree->focused_leaf, "Tab while zoomed zooms the newly focused pane");
    ASSERT_INT_EQ(tree->zoomed_leaf->w, 100, "The newly zoomed pane fills the width");
    wm_node_t *before = tree->focused_leaf;
    wm_focus_direction(tree, KEY_ALT_RIGHT);
    ASSERT_TRUE(tree->focused_leaf != before, "Alt+Right while zoomed uses the tiled layout to move");
    ASSERT_TRUE(tree->zoomed_leaf == tree->focused_leaf, "Alt+Arrow while zoomed zooms the newly focused pane");
    ASSERT_TRUE(wm_find_leaf_at(tree->zoomed_leaf, 5, 5) == tree->zoomed_leaf, "A click anywhere lands on the zoomed pane");
    ASSERT_TRUE(wm_split_focused(tree, SPLIT_VERTICAL, PANE_LIVE_LOGS), "Split while zoomed succeeds");
    ASSERT_TRUE(tree->zoomed_leaf == NULL, "Split unzooms so the new pane is visible");
    wm_tree_destroy(tree);
    TEST_PASS("test_wm_zoom_follows_focus");
}

static int count_leaves(const wm_node_t *n) {
    if (!n) return 0;
    if (n->type == NODE_LEAF) return 1;
    return count_leaves(n->left) + count_leaves(n->right);
}

static void test_wm_close_zoomed(void) {
    TEST_START("test_wm_close_zoomed");
    wm_tree_t *tree = wm_tree_create_default(120, 50);
    ASSERT_TRUE(wm_split_focused(tree, SPLIT_VERTICAL, PANE_PERSISTENCE), "Split must succeed");
    wm_toggle_zoom(tree);
    ASSERT_TRUE(tree->zoomed_leaf == tree->focused_leaf, "Focused leaf is zoomed");
    ASSERT_TRUE(wm_close_focused(tree), "Closing zoomed pane must succeed");
    ASSERT_TRUE(tree->zoomed_leaf == NULL, "Zoom must be cleared when zoomed leaf closes");
    ASSERT_INT_EQ(tree->focused_leaf->type, NODE_LEAF, "Focus must land on a leaf");
    wm_recalculate_layout(tree, 0, 1, 120, 48); /* ASan flags any freed-node access */
    wm_tree_destroy(tree);
    TEST_PASS("test_wm_close_zoomed");
}

static bool leaves_inside(const wm_node_t *n, int x, int y, int w, int h) {
    if (!n) return true;
    if (n->type == NODE_SPLIT) return leaves_inside(n->left, x, y, w, h) && leaves_inside(n->right, x, y, w, h);
    return n->w >= 1 && n->h >= 1 && n->x >= x && n->y >= y && n->x + n->w <= x + w && n->y + n->h <= y + h;
}

static void test_wm_tiny_screen(void) {
    TEST_START("test_wm_tiny_screen");
    wm_tree_t *tree = wm_tree_create_default(120, 50);
    wm_split_focused(tree, SPLIT_HORIZONTAL, PANE_PERSISTENCE);
    for (int w = 1; w < 24; w++)
        for (int h = 1; h < 10; h++) {
            wm_recalculate_layout(tree, 0, 1, w, h);
            ASSERT_TRUE(leaves_inside(tree->root, 0, 1, w, h), "Panes stay below the top bar with no negative size");
        }
    wm_tree_destroy(tree);
    TEST_PASS("test_wm_tiny_screen");
}

static void test_wm_preserves_bounds_on_resize_and_actions(void) {
    TEST_START("test_wm_preserves_bounds_on_resize_and_actions");
    wm_tree_t *tree = wm_tree_create_default(120, 40);
    wm_recalculate_layout(tree, 0, 2, 120, 37);

    /* Zoom, resize terminal while zoomed, switch focus, then unzoom: bounds must track the new screen size. */
    wm_toggle_zoom(tree);
    ASSERT_INT_EQ(tree->zoomed_leaf->y, 2, "Zoom keeps origin_y=2 below tab strip");
    ASSERT_INT_EQ(tree->zoomed_leaf->h, 37, "Zoom keeps exact workspace height");
    wm_recalculate_layout(tree, 0, 2, 160, 45);
    ASSERT_INT_EQ(tree->zoomed_leaf->w, 160, "Resize while zoomed widens zoomed leaf");
    ASSERT_INT_EQ(tree->zoomed_leaf->h, 45, "Resize while zoomed heightens zoomed leaf");
    wm_focus_next(tree);
    ASSERT_INT_EQ(tree->zoomed_leaf->w, 160, "Tab while zoomed keeps resized width");
    ASSERT_INT_EQ(tree->zoomed_leaf->h, 45, "Tab while zoomed keeps resized height");
    wm_toggle_zoom(tree);
    ASSERT_INT_EQ(tree->root->y, 2, "Unzoom preserves origin_y=2");
    ASSERT_INT_EQ(tree->root->w, 160, "Unzoom tiles to resized width");
    ASSERT_INT_EQ(tree->root->h, 45, "Unzoom tiles to resized height");

    /* Split, adjust ratio, and close must not shrink height by 2 rows each time. */
    wm_adjust_split_ratio(tree, 0.05f);
    ASSERT_INT_EQ(tree->root->h, 45, "Adjust split ratio preserves height");
    ASSERT_TRUE(wm_split_focused(tree, SPLIT_HORIZONTAL, PANE_PERSISTENCE), "Split succeeds");
    ASSERT_INT_EQ(tree->root->h, 45, "Split preserves height");
    ASSERT_TRUE(wm_close_focused(tree), "Close succeeds");
    ASSERT_INT_EQ(tree->root->h, 45, "Close preserves height");

    /* Zero / negative dimensions clamp cleanly instead of underflowing. */
    wm_recalculate_layout(tree, 0, 2, 0, 0);
    ASSERT_TRUE(leaves_inside(tree->root, 0, 2, 1, 1), "Zero size clamps to 1x1 safely");

    wm_tree_destroy(tree);
    TEST_PASS("test_wm_preserves_bounds_on_resize_and_actions");
}

static void test_wm_split_limits(void) {
    TEST_START("test_wm_split_limits");
    wm_tree_t *tree = wm_tree_create_default(120, 50);
    int guard = 0;
    while (wm_split_focused(tree, SPLIT_VERTICAL, PANE_PERSISTENCE) && guard < 100) guard++;
    ASSERT_TRUE(guard < 100, "Vertical splitting must stop");
    ASSERT_TRUE(tree->focused_leaf->w >= 10, "Pane width stays above minimum");
    wm_tree_destroy(tree);

    /* Huge screen, splits spread across leaves (focus cycles): only the 32-leaf cap can stop splitting. */
    tree = wm_tree_create_default(100000, 100000);
    guard = 0;
    while (wm_split_focused(tree, (guard % 2) ? SPLIT_VERTICAL : SPLIT_HORIZONTAL, PANE_PERSISTENCE) &&
           guard < 100) {
        guard++;
        wm_focus_next(tree);
    }
    ASSERT_INT_EQ(count_leaves(tree->root), 32, "Leaf count capped at 32");
    ASSERT_TRUE(!wm_split_focused(tree, SPLIT_VERTICAL, PANE_PERSISTENCE), "Split beyond cap returns false");
    wm_tree_destroy(tree);
    TEST_PASS("test_wm_split_limits");
}

static void test_wm_swap_directions(void) {
    TEST_START("test_wm_swap_directions");
    wm_tree_t *tree = wm_tree_create_default(120, 50);
    int before = count_leaves(tree->root);
    const key_type_t dirs[] = {KEY_RIGHT, KEY_DOWN, KEY_LEFT, KEY_UP,
                               KEY_ALT_RIGHT, KEY_ALT_DOWN, KEY_ALT_LEFT, KEY_ALT_UP};
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
        (void)wm_swap_focused_adjacent(tree, dirs[i]);
        ASSERT_INT_EQ(count_leaves(tree->root), before, "Swap keeps leaf count");
        ASSERT_INT_EQ(tree->focused_leaf->type, NODE_LEAF, "Focus stays on a leaf");
    }
    wm_tree_destroy(tree);
    TEST_PASS("test_wm_swap_directions");
}

static void test_wm_resize(void) {
    TEST_START("test_wm_resize");
    wm_tree_t *tree = wm_tree_create_default(100, 40);
    wm_recalculate_layout(tree, 0, 1, 100, 38);
    wm_node_t *storage = tree->focused_leaf;
    int border = storage->x + storage->w - 1;
    wm_node_t *root_split = wm_find_divider_at(tree->root, border, 10);
    ASSERT_TRUE(root_split == tree->root, "Column border belongs to the root split");
    ASSERT_TRUE(wm_find_divider_at(tree->root, border - 3, 10) == NULL, "Inside a pane is not a border");
    ASSERT_TRUE(wm_find_divider_at(tree->root, border - 1, 10) == root_split, "The cell left of a border grabs it");
    ASSERT_TRUE(wm_find_divider_at(tree->root, border + 1, 10) == root_split, "The cell right of a border grabs it");
    wm_node_t *row_split = wm_find_divider_at(tree->root, 5, storage->y + storage->h - 1);
    ASSERT_TRUE(row_split == storage->parent, "Row border belongs to the left column split");
    ASSERT_TRUE(wm_find_divider_at(tree->root, border, storage->y + storage->h - 1) == root_split,
                "On a junction the exact border wins over a near one");
    ASSERT_TRUE(wm_find_divider_at(tree->root, border - 1, storage->y + storage->h - 1) == row_split,
                "Exactly on the row border beats near the column border");

    wm_move_divider(tree, root_split, 30, 10);
    ASSERT_INT_EQ(storage->x + storage->w - 1, 30, "Border lands on the dragged column");
    wm_move_divider(tree, root_split, 0, 10);
    ASSERT_INT_EQ(storage->w, 10, "Dragging past the edge keeps the minimum width");

    wm_move_divider(tree, root_split, 40, 10);
    ASSERT_TRUE(wm_resize_focused(tree, KEY_RIGHT, 2), "Focused pane has a column border");
    ASSERT_INT_EQ(storage->x + storage->w - 1, 42, "l moves the border right");
    int h = storage->h;
    ASSERT_TRUE(wm_resize_focused(tree, KEY_UP, 3), "Focused pane has a row border");
    ASSERT_INT_EQ(storage->h, h - 3, "k moves the border up");
    wm_toggle_zoom(tree);
    ASSERT_TRUE(!wm_resize_focused(tree, KEY_RIGHT, 2), "No resizing while zoomed");
    wm_tree_destroy(tree);
    TEST_PASS("test_wm_resize");
}

static void test_drive_priority(void) {
    TEST_START("test_drive_priority");
    drive_item_t d = {.fs_type = "ntfs"};
    ASSERT_TRUE(pane_drive_is_priority(&d), "An NTFS system partition is a priority");
    d.is_boot_media = true;
    ASSERT_TRUE(!pane_drive_is_priority(&d), "The Bootle stick never is");
    drive_item_t esp = {.fs_type = "vfat"};
    ASSERT_TRUE(!pane_drive_is_priority(&esp) && !pane_drive_is_locked(&esp), "An ESP is neither");
    drive_item_t bl = {.fs_type = "BitLocker"};
    ASSERT_TRUE(pane_drive_is_priority(&bl) && pane_drive_is_locked(&bl), "BitLocker is a locked priority");
    drive_item_t list[] = {{.fs_type = "vfat"}, {.fs_type = "crypto_LUKS"}, {.fs_type = "ext4"}};
    ASSERT_INT_EQ(pane_pick_target(list, 3), 2, "A readable system beats a locked one");
    ASSERT_INT_EQ(pane_pick_target(list, 2), 1, "A locked system beats none");
    ASSERT_INT_EQ(pane_pick_target(list, 1), -1, "An ESP alone is not preselected");
    ASSERT_STR_EQ(pane_drive_kind(&list[2]), "Linux", "ext4 reads as Linux");
    ASSERT_STR_EQ(pane_drive_kind(&d), "Bootle USB", "The boot stick is named");
    drive_item_t cd = {.name = "/dev/sr0", .is_boot_media = true};
    ASSERT_STR_EQ(pane_drive_kind(&cd), "Bootle CD", "A CD boot is not called a USB");
    drive_item_t blank = {.fs_type = "unknown"};
    ASSERT_TRUE(pane_drive_is_blank(&blank) && !pane_drive_is_blank(&list[2]), "Only a disk with no known filesystem is blank");
    ASSERT_STR_EQ(pane_drive_kind(&blank), "No filesystem", "A blank disk says so");
    TEST_PASS("test_drive_priority");
}

static void test_finding_filter(void) {
    forensic_scan_report_t *r = calloc(1, sizeof(*r));
    ASSERT_TRUE(r != NULL, "report allocates");
    r->mbr.threats_detected = 2;
    r->mbr.findings[0].severity = SEVERITY_HIGH;
    r->mbr.findings[1].severity = SEVERITY_LOW;
    r->uefi.bootkits_detected = 1;
    r->uefi.findings[0].severity = SEVERITY_MEDIUM;
    scan_finding_t f;
    ASSERT_INT_EQ(pane_finding_shown(r, SEVERITY_INFO, ""), 3, "No filter shows all");
    ASSERT_INT_EQ(pane_finding_shown(r, SEVERITY_MEDIUM, ""), 2, "MEDIUM and above drops LOW");
    ASSERT_INT_EQ(pane_finding_index(r, SEVERITY_MEDIUM, "", 1, &f), 2, "Second shown row is the UEFI finding");
    ASSERT_INT_EQ(pane_finding_index(r, SEVERITY_HIGH, "", 1, &f), -1, "Past the end");
    ASSERT_TRUE(strstr(pane_next_step(SEVERITY_MEDIUM), "normal setup") != NULL, "MEDIUM says a normal setup can do this");
    snprintf(r->uefi.findings[0].file_path, sizeof(r->uefi.findings[0].file_path), "/EFI/Boot/BOOTX64.EFI");
    ASSERT_INT_EQ(pane_finding_shown(r, SEVERITY_INFO, "bootx64"), 1, "Search matches the place, ignoring case");
    ASSERT_INT_EQ(pane_finding_shown(r, SEVERITY_HIGH, "bootx64"), 0, "Search and severity filter combine");
    ASSERT_INT_EQ(pane_finding_shown(r, SEVERITY_INFO, "nothing-like-this"), 0, "No match shows none");
    ASSERT_TRUE(strstr(pane_engine_meaning(SCAN_MOD_UEFI), "EFI partition") != NULL, "UEFI engine reads in plain words");
    free(r);
    TEST_PASS("test_finding_filter");
}

static void test_storage_keys(void) {
    static tui_app_state_t app;
    wm_node_t node = {.pane_type = PANE_STORAGE_DEVICES};
    input_event_t space = {.type = KEY_CHAR, .ch = ' '}, enter = {.type = KEY_ENTER};
    ASSERT_TRUE(pane_handle_input(&node, &space, &app) && pane_handle_input(&node, &enter, &app), "No drives: keys handled");
    ASSERT_TRUE(strstr(app.status_msg, "No drives") != NULL, "No drives: says so");

    app.drive_count = 2;
    snprintf(app.drives[0].name, sizeof(app.drives[0].name), "/dev/sda1");
    snprintf(app.drives[0].fs_type, sizeof(app.drives[0].fs_type), "ext4");
    app.drives[0].is_ro_mounted = true;
    snprintf(app.drives[1].name, sizeof(app.drives[1].name), "/dev/sdb1");
    snprintf(app.drives[1].fs_type, sizeof(app.drives[1].fs_type), "ext4");
    app.drive_cursor = 1;
    ASSERT_TRUE(pane_handle_input(&node, &enter, &app) && !app.drives[1].is_ro_mounted, "Second mount refused");
    ASSERT_TRUE(strstr(app.status_msg, "/dev/sda1 is already open") != NULL, "Refusal names the open drive");

    snprintf(app.drives[1].fs_type, sizeof(app.drives[1].fs_type), "BitLocker");
    pane_handle_input(&node, &enter, &app);
    ASSERT_TRUE(app.show_luks_modal && app.luks_bitlocker, "Enter on BitLocker opens the bitlk unlock");
    app.show_luks_modal = false;
    app.luks_unlocked = true;
    pane_handle_input(&node, &enter, &app);
    ASSERT_TRUE(!app.show_luks_modal && strstr(app.status_msg, "already unlocked"), "Second unlock refused");
    TEST_PASS("test_storage_keys");
}

int main(void) {
    test_storage_keys();
    test_drive_priority();
    test_finding_filter();
    test_wm_resize();
    printf("\n--- Running BSP Window Manager Tests ---\n");
    test_wm_tree_creation();
    test_wm_tree_simple();
    test_wm_splits_and_zoom();
    test_wm_find_leaf_at();
    test_wm_close_zoomed();
    test_wm_zoom_follows_focus();
    test_wm_split_limits();
    test_wm_tiny_screen();
    test_wm_preserves_bounds_on_resize_and_actions();
    test_wm_swap_directions();
    TEST_SUMMARY();
    return 0;
}
