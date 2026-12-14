/**
 * @file wm.c
 * @brief Implementation of the BSP dynamic tiling window manager.
 */
#include "tui/wm.h"

#include <stdlib.h>
#include <string.h>

#define WM_MAX_LEAVES 32

static wm_node_t *create_leaf(int id, pane_type_t type) {
    wm_node_t *node = (wm_node_t *)calloc(1, sizeof(wm_node_t));
    if (!node) return NULL;
    node->type = NODE_LEAF;
    node->id = id;
    node->pane_type = type;
    node->split_ratio = 0.5f;
    return node;
}

static wm_node_t *create_split(split_direction_t dir, float ratio, wm_node_t *left, wm_node_t *right) {
    wm_node_t *node = (wm_node_t *)calloc(1, sizeof(wm_node_t));
    if (!node) return NULL;
    node->type = NODE_SPLIT;
    node->split_dir = dir;
    node->split_ratio = ratio;
    node->left = left;
    node->right = right;
    if (left) left->parent = node;
    if (right) right->parent = node;
    return node;
}

static void free_node(wm_node_t *node) {
    if (!node) return;
    if (node->type == NODE_SPLIT) {
        free_node(node->left);
        free_node(node->right);
    }
    free(node);
}

static void compute_node_layout(wm_node_t *node, int x, int y, int w, int h) {
    if (!node) return;
    node->x = x;
    node->y = y;
    node->w = w;
    node->h = h;

    /* Siblings overlap by one cell so they share a border; term_draw_box merges it into a junction. */
    if (node->type == NODE_SPLIT) {
        if (node->split_dir == SPLIT_VERTICAL) {
            /* A pane keeps 10 columns, or half of a narrower parent; never 0 or negative. */
            int m = w < 20 ? w / 2 : 10, left_w = (int)((float)w * node->split_ratio);
            if (left_w > w - m) left_w = w - m;
            if (left_w < m) left_w = m;
            if (left_w < 1) left_w = 1;
            int right_w = w - left_w + 1;

            compute_node_layout(node->left, x, y, left_w, h);
            compute_node_layout(node->right, x + left_w - 1, y, right_w, h);
        } else {
            int m = h < 8 ? h / 2 : 4, top_h = (int)((float)h * node->split_ratio);
            if (top_h > h - m) top_h = h - m;
            if (top_h < m) top_h = m;
            if (top_h < 1) top_h = 1;
            int bottom_h = h - top_h + 1;

            compute_node_layout(node->left, x, y, w, top_h);
            compute_node_layout(node->right, x, y + top_h - 1, w, bottom_h);
        }
    }
}

void wm_recalculate_layout(wm_tree_t *tree, int x, int y, int w, int h) {
    if (!tree || !tree->root) return;
    if (w < 1) w = 1;
    if (h < 1) h = 1;
    tree->origin_x = x;
    tree->origin_y = y;
    tree->screen_w = w;
    tree->screen_h = h;

    if (tree->zoomed_leaf) {
        tree->zoomed_leaf->x = x;
        tree->zoomed_leaf->y = y;
        tree->zoomed_leaf->w = w;
        tree->zoomed_leaf->h = h;
    } else {
        compute_node_layout(tree->root, x, y, w, h);
    }
}

wm_tree_t *wm_tree_create_default(int screen_w, int screen_h) {
    wm_tree_t *tree = (wm_tree_t *)calloc(1, sizeof(wm_tree_t));
    if (!tree) return NULL;

    tree->next_id = 1;

    // Default 4-pane layout:
    // Left column: Storage (top) & Engines (bottom)
    // Right column: Findings (top, holds the verdict) & Log (bottom)
    wm_node_t *p1 = create_leaf(tree->next_id++, PANE_STORAGE_DEVICES);
    wm_node_t *p2 = create_leaf(tree->next_id++, PANE_SCANNER_MODULES);
    wm_node_t *left_col = create_split(SPLIT_HORIZONTAL, 0.62f, p1, p2);

    wm_node_t *p3 = create_leaf(tree->next_id++, PANE_THREAT_INSPECTOR);
    wm_node_t *p4 = create_leaf(tree->next_id++, PANE_LIVE_LOGS);
    wm_node_t *right_col = create_split(SPLIT_HORIZONTAL, 0.55f, p3, p4);

    tree->root = create_split(SPLIT_VERTICAL, 0.40f, left_col, right_col);
    tree->focused_leaf = p1;
    tree->zoomed_leaf = NULL;

    wm_recalculate_layout(tree, 0, 1, screen_w, screen_h > 2 ? screen_h - 2 : 1);
    return tree;
}

/* New-user layout: Storage beside the Threat inspector; the engines and log live in the full dashboard. */
wm_tree_t *wm_tree_create_simple(int screen_w, int screen_h) {
    wm_tree_t *tree = calloc(1, sizeof(wm_tree_t));
    if (!tree) return NULL;
    tree->next_id = 1;
    wm_node_t *p1 = create_leaf(tree->next_id++, PANE_STORAGE_DEVICES);
    wm_node_t *p2 = create_leaf(tree->next_id++, PANE_THREAT_INSPECTOR);
    tree->root = create_split(SPLIT_VERTICAL, 0.45f, p1, p2);
    tree->focused_leaf = p1;
    wm_recalculate_layout(tree, 0, 1, screen_w, screen_h > 2 ? screen_h - 2 : 1);
    return tree;
}

/* Zoomed, a focus move carries the zoom along: keys and clicks must never reach a hidden pane. */
static void follow_zoom(wm_tree_t *tree) {
    if (!tree->zoomed_leaf) return;
    tree->zoomed_leaf = tree->focused_leaf;
    wm_recalculate_layout(tree, tree->origin_x, tree->origin_y, tree->screen_w, tree->screen_h);
}

/* The tiled geometry, even while zoomed (the zoomed leaf otherwise holds the whole screen). */
static void tiled_layout(wm_tree_t *tree) {
    if (tree->zoomed_leaf) compute_node_layout(tree->root, tree->origin_x, tree->origin_y, tree->screen_w, tree->screen_h);
}

static void collect_leaves(wm_node_t *node, wm_node_t **leaves, int *count, int max) {
    if (!node || *count >= max) return;
    if (node->type == NODE_LEAF) {
        leaves[(*count)++] = node;
    } else {
        collect_leaves(node->left, leaves, count, max);
        collect_leaves(node->right, leaves, count, max);
    }
}

void wm_focus_next(wm_tree_t *tree) {
    if (!tree || !tree->root) return;
    wm_node_t *leaves[WM_MAX_LEAVES];
    int count = 0;
    collect_leaves(tree->root, leaves, &count, WM_MAX_LEAVES);
    if (count <= 1) return;

    for (int i = 0; i < count; i++) {
        if (leaves[i] == tree->focused_leaf) {
            tree->focused_leaf = leaves[(i + 1) % count];
            follow_zoom(tree);
            return;
        }
    }
    tree->focused_leaf = leaves[0];
    follow_zoom(tree);
}

void wm_focus_direction(wm_tree_t *tree, key_type_t dir) {
    if (!tree || !tree->focused_leaf) return;
    wm_node_t *leaves[WM_MAX_LEAVES];
    int count = 0;
    collect_leaves(tree->root, leaves, &count, WM_MAX_LEAVES);
    if (count <= 1) return;
    tiled_layout(tree);

    wm_node_t *curr = tree->focused_leaf;
    int curr_cx = curr->x + curr->w / 2;
    int curr_cy = curr->y + curr->h / 2;

    wm_node_t *best = NULL;
    int best_dist = 999999;

    for (int i = 0; i < count; i++) {
        wm_node_t *cand = leaves[i];
        if (cand == curr) continue;

        int cand_cx = cand->x + cand->w / 2;
        int cand_cy = cand->y + cand->h / 2;

        bool valid = false;
        if ((dir == KEY_LEFT || dir == KEY_ALT_LEFT) && cand_cx < curr_cx) valid = true;
        if ((dir == KEY_RIGHT || dir == KEY_ALT_RIGHT) && cand_cx > curr_cx) valid = true;
        if ((dir == KEY_UP || dir == KEY_ALT_UP) && cand_cy < curr_cy) valid = true;
        if ((dir == KEY_DOWN || dir == KEY_ALT_DOWN) && cand_cy > curr_cy) valid = true;

        if (valid) {
            int dx = cand_cx - curr_cx;
            int dy = cand_cy - curr_cy;
            int dist = dx * dx + dy * dy;
            if (dist < best_dist) {
                best_dist = dist;
                best = cand;
            }
        }
    }

    if (best) tree->focused_leaf = best;
    follow_zoom(tree);
}

void wm_toggle_zoom(wm_tree_t *tree) {
    if (!tree || !tree->focused_leaf) return;
    if (tree->zoomed_leaf) {
        tree->zoomed_leaf = NULL;
    } else {
        tree->zoomed_leaf = tree->focused_leaf;
    }
    wm_recalculate_layout(tree, tree->origin_x, tree->origin_y, tree->screen_w, tree->screen_h);
}

bool wm_split_focused(wm_tree_t *tree, split_direction_t dir, pane_type_t new_pane) {
    if (!tree || !tree->focused_leaf) return false;
    wm_node_t *curr = tree->focused_leaf;
    wm_node_t *parent = curr->parent;

    /* collect_leaves callers use 32-slot arrays; also keep each half usable. */
    wm_node_t *leaves[WM_MAX_LEAVES];
    int count = 0;
    collect_leaves(tree->root, leaves, &count, WM_MAX_LEAVES);
    if (count >= WM_MAX_LEAVES) return false;
    tiled_layout(tree);
    if (dir == SPLIT_VERTICAL ? curr->w / 2 < 10 : curr->h / 2 < 3) return false;

    wm_node_t *new_leaf = create_leaf(tree->next_id++, new_pane);
    if (!new_leaf) return false;

    wm_node_t *new_split = create_split(dir, 0.5f, curr, new_leaf);
    if (!new_split) {
        free(new_leaf);
        return false;
    }

    if (parent) {
        if (parent->left == curr) {
            parent->left = new_split;
        } else {
            parent->right = new_split;
        }
        new_split->parent = parent;
    } else {
        tree->root = new_split;
        new_split->parent = NULL;
    }

    tree->focused_leaf = new_leaf;
    tree->zoomed_leaf = NULL; /* the new pane must be visible */
    wm_recalculate_layout(tree, tree->origin_x, tree->origin_y, tree->screen_w, tree->screen_h);
    return true;
}

bool wm_swap_focused_adjacent(wm_tree_t *tree, key_type_t dir) {
    if (!tree || !tree->focused_leaf) return false;
    wm_node_t *orig = tree->focused_leaf;
    wm_focus_direction(tree, dir);
    wm_node_t *target = tree->focused_leaf;

    if (target != orig) {
        // Swap pane types and data
        pane_type_t temp_type = orig->pane_type;
        void *temp_data = orig->pane_data;

        orig->pane_type = target->pane_type;
        orig->pane_data = target->pane_data;

        target->pane_type = temp_type;
        target->pane_data = temp_data;
        return true;
    }
    return false;
}

void wm_adjust_split_ratio(wm_tree_t *tree, float delta) {
    if (!tree || !tree->focused_leaf || !tree->focused_leaf->parent) return;
    wm_node_t *parent = tree->focused_leaf->parent;
    parent->split_ratio += delta;
    if (parent->split_ratio < 0.15f) parent->split_ratio = 0.15f;
    if (parent->split_ratio > 0.85f) parent->split_ratio = 0.85f;
    wm_recalculate_layout(tree, tree->origin_x, tree->origin_y, tree->screen_w, tree->screen_h);
}

bool wm_close_focused(wm_tree_t *tree) {
    if (!tree || !tree->focused_leaf || !tree->focused_leaf->parent) return false;
    wm_node_t *curr = tree->focused_leaf;
    wm_node_t *parent = curr->parent;
    wm_node_t *sibling = (parent->left == curr) ? parent->right : parent->left;
    wm_node_t *grandparent = parent->parent;

    if (grandparent) {
        if (grandparent->left == parent) {
            grandparent->left = sibling;
        } else {
            grandparent->right = sibling;
        }
        sibling->parent = grandparent;
    } else {
        tree->root = sibling;
        sibling->parent = NULL;
    }

    parent->left = NULL;
    parent->right = NULL;
    free_node(parent);
    if (tree->zoomed_leaf == curr) tree->zoomed_leaf = NULL;
    free(curr);

    /* sibling may be a split subtree; focus must always be a leaf. */
    while (sibling->type == NODE_SPLIT) sibling = sibling->left;
    tree->focused_leaf = sibling;
    wm_recalculate_layout(tree, tree->origin_x, tree->origin_y, tree->screen_w, tree->screen_h);
    return true;
}

static wm_node_t *divider_within(wm_node_t *node, int x, int y, int slack) {
    if (!node || node->type != NODE_SPLIT || !node->left) return NULL;
    const wm_node_t *a = node->left;
    bool hit = node->split_dir == SPLIT_VERTICAL
                   ? abs(x - (a->x + a->w - 1)) <= slack && y >= node->y && y < node->y + node->h
                   : abs(y - (a->y + a->h - 1)) <= slack && x >= node->x && x < node->x + node->w;
    if (hit) return node;
    wm_node_t *d = divider_within(node->left, x, y, slack);
    return d ? d : divider_within(node->right, x, y, slack);
}

/* A 1-cell line is hard to hit with a mouse: the cells either side count too, unless another border runs through (x, y). */
wm_node_t *wm_find_divider_at(wm_node_t *node, int x, int y) {
    wm_node_t *d = divider_within(node, x, y, 0);
    return d ? d : divider_within(node, x, y, 1);
}

void wm_move_divider(wm_tree_t *tree, wm_node_t *split, int x, int y) {
    if (!tree || !tree->root || !split || split->type != NODE_SPLIT || tree->zoomed_leaf) return;
    bool vert = split->split_dir == SPLIT_VERTICAL;
    int size = vert ? split->w : split->h;
    if (size <= 0) return;
    /* The border is the last cell of the first child; +0.5 so the layout's truncation lands on that cell. */
    float first = (float)((vert ? x - split->x : y - split->y) + 1);
    float ratio = (first + 0.5f) / (float)size;
    split->split_ratio = ratio < 0.0f ? 0.0f : ratio > 1.0f ? 1.0f : ratio; /* layout clamps to minimum pane sizes */
    compute_node_layout(tree->root, tree->root->x, tree->root->y, tree->root->w, tree->root->h);
}

bool wm_resize_focused(wm_tree_t *tree, key_type_t dir, int cells) {
    if (!tree || !tree->focused_leaf || tree->zoomed_leaf) return false;
    split_direction_t axis = dir == KEY_LEFT || dir == KEY_RIGHT ? SPLIT_VERTICAL : SPLIT_HORIZONTAL;
    wm_node_t *s = tree->focused_leaf->parent;
    while (s && s->split_dir != axis) s = s->parent;
    if (!s) return false;
    int step = dir == KEY_LEFT || dir == KEY_UP ? -cells : cells;
    if (axis == SPLIT_VERTICAL) wm_move_divider(tree, s, s->left->x + s->left->w - 1 + step, 0);
    else wm_move_divider(tree, s, 0, s->left->y + s->left->h - 1 + step);
    return true;
}

wm_node_t *wm_find_leaf_at(wm_node_t *node, int x, int y) {
    if (!node) return NULL;
    if (node->type == NODE_LEAF) {
        if (x >= node->x && x < node->x + node->w && y >= node->y && y < node->y + node->h) {
            return node;
        }
        return NULL;
    }
    wm_node_t *l = wm_find_leaf_at(node->left, x, y);
    if (l) return l;
    return wm_find_leaf_at(node->right, x, y);
}

void wm_tree_destroy(wm_tree_t *tree) {
    if (!tree) return;
    free_node(tree->root);
    free(tree);
}
