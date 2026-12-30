//! Virtual hierarchical directory tree builder over flat archive entry lists.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use crate::error::{ArchiveError, Result};
use crate::types::{ArchiveEntry, EntryKind, TreeNode};

/// Maximum path depth accepted when constructing a virtual directory tree, preventing
/// quadratic path-prefix allocation and stack overflow on crafted deeply-nested paths.
pub const MAX_TREE_DEPTH: usize = 256;
/// Maximum cumulative bytes of materialized node paths across a single virtual tree (`32 MiB`).
pub const MAX_TREE_PATH_BYTES: usize = 32 * 1024 * 1024;

#[derive(Default)]
struct BuilderNode {
    name: String,
    path: String,
    kind: Option<EntryKind>,
    size: u64,
    compressed_size: u64,
    encrypted: bool,
    modified_epoch_secs: Option<i64>,
    children: BTreeMap<String, BuilderNode>,
}

/// Builds a sorted hierarchical [`TreeNode`] tree from flat [`ArchiveEntry`] metadata
/// without extracting anything to disk, enforcing depth and memory limits against pathological
/// archive paths.
pub fn try_build_virtual_tree(entries: &[ArchiveEntry], prefix: Option<&str>) -> Result<TreeNode> {
    let mut root = BuilderNode {
        name: String::new(),
        path: String::new(),
        kind: Some(EntryKind::Directory),
        ..BuilderNode::default()
    };
    let mut total_path_bytes: usize = 0;

    for entry in entries {
        let normalized = entry.path.trim_matches('/');
        if normalized.is_empty() {
            continue;
        }
        let segments: Vec<&str> = normalized.split('/').filter(|s| !s.is_empty()).collect();
        if segments.is_empty() {
            continue;
        }
        if segments.len() > MAX_TREE_DEPTH {
            return Err(ArchiveError::LimitExceeded(format!(
                "archive entry path depth {} exceeds maximum virtual tree depth ({MAX_TREE_DEPTH})",
                segments.len()
            )));
        }

        let mut cursor = &mut root;
        let mut prefix_path = String::new();
        for (idx, seg) in segments.iter().enumerate() {
            if !prefix_path.is_empty() {
                prefix_path.push('/');
            }
            prefix_path.push_str(seg);

            let is_last = idx + 1 == segments.len();
            if !cursor.children.contains_key(*seg) {
                let added = seg.len().saturating_add(prefix_path.len());
                total_path_bytes = total_path_bytes.saturating_add(added);
                if total_path_bytes > MAX_TREE_PATH_BYTES {
                    return Err(ArchiveError::LimitExceeded(format!(
                        "virtual tree metadata exceeds maximum path budget ({MAX_TREE_PATH_BYTES} bytes)"
                    )));
                }
                cursor.children.insert(
                    (*seg).to_owned(),
                    BuilderNode {
                        name: (*seg).to_owned(),
                        path: prefix_path.clone(),
                        kind: if is_last {
                            Some(entry.kind)
                        } else {
                            Some(EntryKind::Directory)
                        },
                        ..BuilderNode::default()
                    },
                );
            }

            let child = cursor.children.get_mut(*seg).expect("inserted above");
            if is_last {
                child.kind = Some(entry.kind);
                child.size = entry.size;
                child.compressed_size = entry.compressed_size;
                child.encrypted = child.encrypted || entry.encrypted;
                child.modified_epoch_secs = entry.modified_epoch_secs;
            } else if child.kind.is_none() {
                child.kind = Some(EntryKind::Directory);
            }

            cursor = child;
        }
    }

    let full_tree = finalize_node_iterative(root);

    if let Some(raw_prefix) = prefix {
        let clean = raw_prefix.trim_matches('/');
        if clean.is_empty() {
            return Ok(full_tree);
        }
        if let Some(found) = find_subtree_iterative(&full_tree, clean) {
            return Ok(found.clone());
        }
        return Ok(TreeNode {
            name: clean.rsplit('/').next().unwrap_or(clean).to_owned(),
            path: clean.to_owned(),
            kind: EntryKind::Directory,
            size: 0,
            compressed_size: 0,
            encrypted: false,
            modified_epoch_secs: None,
            file_count: 0,
            children: Vec::new(),
        });
    }

    Ok(full_tree)
}

/// Builds a sorted hierarchical [`TreeNode`] tree from flat [`ArchiveEntry`] metadata
/// without extracting anything to disk.
///
/// Entries exceeding [`MAX_TREE_DEPTH`] or [`MAX_TREE_PATH_BYTES`] are skipped in this infallible
/// helper; prefer [`try_build_virtual_tree`] or [`crate::browse_tree`] to surface limit errors.
pub fn build_virtual_tree(entries: &[ArchiveEntry], prefix: Option<&str>) -> TreeNode {
    if let Ok(tree) = try_build_virtual_tree(entries, prefix) {
        return tree;
    }
    let safe_entries: Vec<ArchiveEntry> = entries
        .iter()
        .filter(|e| e.path.split('/').filter(|s| !s.is_empty()).count() <= MAX_TREE_DEPTH)
        .cloned()
        .collect();
    try_build_virtual_tree(&safe_entries, prefix).unwrap_or_else(|_| TreeNode {
        name: String::new(),
        path: String::new(),
        kind: EntryKind::Directory,
        size: 0,
        compressed_size: 0,
        encrypted: false,
        modified_epoch_secs: None,
        file_count: 0,
        children: Vec::new(),
    })
}

/// Iteratively converts a [`BuilderNode`] hierarchy into [`TreeNode`] using an explicit stack,
/// guaranteeing zero recursion-depth stack overflow even for deep trees.
fn finalize_node_iterative(root: BuilderNode) -> TreeNode {
    struct Frame {
        name: String,
        path: String,
        kind: EntryKind,
        size: u64,
        compressed_size: u64,
        encrypted: bool,
        modified_epoch_secs: Option<i64>,
        pending_children: std::vec::IntoIter<BuilderNode>,
        done_children: Vec<TreeNode>,
    }

    let make_frame = |node: BuilderNode| -> Frame {
        let children: Vec<BuilderNode> = node.children.into_values().collect();
        Frame {
            name: node.name,
            path: node.path,
            kind: node.kind.unwrap_or(EntryKind::Directory),
            size: node.size,
            compressed_size: node.compressed_size,
            encrypted: node.encrypted,
            modified_epoch_secs: node.modified_epoch_secs,
            pending_children: children.into_iter(),
            done_children: Vec::new(),
        }
    };

    let mut stack = vec![make_frame(root)];

    while let Some(top) = stack.last_mut() {
        if let Some(next_child) = top.pending_children.next() {
            stack.push(make_frame(next_child));
            continue;
        }

        let mut frame = stack.pop().expect("non-empty stack");
        frame.done_children.sort_by(|a, b| {
            let a_dir = a.kind == EntryKind::Directory;
            let b_dir = b.kind == EntryKind::Directory;
            b_dir.cmp(&a_dir).then_with(|| a.name.cmp(&b.name))
        });

        let built = if frame.kind == EntryKind::Directory {
            let mut total_size = 0u64;
            let mut total_compressed = 0u64;
            let mut total_files = 0u64;
            let mut any_encrypted = frame.encrypted;
            for child in &frame.done_children {
                total_size = total_size.saturating_add(child.size);
                total_compressed = total_compressed.saturating_add(child.compressed_size);
                total_files = total_files.saturating_add(child.file_count);
                any_encrypted |= child.encrypted;
            }
            TreeNode {
                name: frame.name,
                path: frame.path,
                kind: frame.kind,
                size: total_size,
                compressed_size: total_compressed,
                encrypted: any_encrypted,
                modified_epoch_secs: frame.modified_epoch_secs,
                file_count: total_files,
                children: frame.done_children,
            }
        } else {
            TreeNode {
                name: frame.name,
                path: frame.path,
                kind: frame.kind,
                size: frame.size,
                compressed_size: frame.compressed_size,
                encrypted: frame.encrypted,
                modified_epoch_secs: frame.modified_epoch_secs,
                file_count: 1,
                children: frame.done_children,
            }
        };

        if let Some(parent) = stack.last_mut() {
            parent.done_children.push(built);
        } else {
            return built;
        }
    }

    unreachable!("stack initialized with root frame")
}

fn find_subtree_iterative<'a>(root: &'a TreeNode, target: &str) -> Option<&'a TreeNode> {
    let mut current = root;
    for seg in target.split('/').filter(|s| !s.is_empty()) {
        current = current.children.iter().find(|child| child.name == seg)?;
    }
    if current.path == target {
        Some(current)
    } else {
        None
    }
}
