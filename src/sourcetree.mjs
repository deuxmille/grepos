/**
 * Sourcetree bookmarks synchronization (`grepos sourcetree --root <dir>`).
 *
 * Scans `<root>` (depth <= 3) for Git repositories and idempotently merges them
 * under a top-level `grepos` BookmarkFolderNode in Sourcetree's `bookmarks.xml`,
 * always creating a timestamped `.bak.<timestamp>` backup first.
 */

import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { escapeXml } from "./mailbox-core.mjs";
import { formatBackupTimestamp } from "./sidecar.mjs";

const SKIP_SCAN_DIRS = new Set([
  ".git",
  ".mailbox",
  ".agents",
  "node_modules",
  "dist",
  "build",
  "target",
  ".venv",
  "__pycache__",
]);

export function resolveSourcetreeBookmarksPath(explicitPath) {
  if (explicitPath && String(explicitPath).trim()) {
    return path.resolve(String(explicitPath).trim());
  }
  const localAppData = process.env.LOCALAPPDATA || "";
  if (!localAppData) return "";
  return path.join(localAppData, "Atlassian", "SourceTree", "bookmarks.xml");
}

/**
 * Recursively discover Git repositories under `rootDir` up to `maxDepth` (default 3).
 * Detects both `.git` directories and `.git` pointer files (worktrees/submodules).
 */
export function discoverGitRepos(rootDir, options = {}) {
  const absRoot = path.resolve(rootDir);
  if (!fs.existsSync(absRoot)) {
    throw new Error(`Root directory does not exist: ${absRoot}`);
  }
  const maxDepth = Number.isFinite(options.maxDepth) ? Math.max(1, Math.trunc(options.maxDepth)) : 3;
  const repos = [];

  function walk(currentDir, depth, relSegments) {
    if (depth > 0) {
      const gitMarker = path.join(currentDir, ".git");
      if (fs.existsSync(gitMarker)) {
        repos.push({
          name: relSegments[relSegments.length - 1],
          relSegments: [...relSegments],
          relPath: relSegments.join("/"),
          absPath: currentDir,
        });
        return;
      }
    }

    if (depth >= maxDepth) return;

    let entries;
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      return;
    }

    const dirs = entries
      .filter((e) => e.isDirectory() && !SKIP_SCAN_DIRS.has(e.name) && !e.name.startsWith("."))
      .map((e) => e.name)
      .sort((a, b) => a.localeCompare(b));

    for (const name of dirs) {
      walk(path.join(currentDir, name), depth + 1, [...relSegments, name]);
    }
  }

  walk(absRoot, 0, []);
  repos.sort((a, b) => a.relPath.localeCompare(b.relPath));
  return repos;
}

function buildRepoTree(repos) {
  const root = { folders: new Map(), repos: [] };

  for (const repo of repos) {
    let cursor = root;
    const folderParts = repo.relSegments.slice(0, -1);
    for (const part of folderParts) {
      if (!cursor.folders.has(part)) {
        cursor.folders.set(part, { name: part, folders: new Map(), repos: [] });
      }
      cursor = cursor.folders.get(part);
    }
    cursor.repos.push(repo);
  }

  return root;
}

function renderBookmarkNode(repo, level, indent, eol) {
  const pad = " ".repeat(indent);
  const pad2 = " ".repeat(indent + 2);
  return [
    `${pad}<TreeViewNode xsi:type="BookmarkNode">`,
    `${pad2}<Level>${level}</Level>`,
    `${pad2}<IsExpanded>false</IsExpanded>`,
    `${pad2}<IsLeaf>true</IsLeaf>`,
    `${pad2}<Name>${escapeXml(repo.name)}</Name>`,
    `${pad2}<Children />`,
    `${pad2}<CanSelect>true</CanSelect>`,
    `${pad2}<HasError>false</HasError>`,
    `${pad2}<Path>${escapeXml(repo.absPath)}</Path>`,
    `${pad2}<RepoType>Git</RepoType>`,
    `${pad}</TreeViewNode>`,
  ].join(eol);
}

function renderFolderNode(name, treeNode, level, indent, eol) {
  const pad = " ".repeat(indent);
  const pad2 = " ".repeat(indent + 2);

  // Merge subfolders and direct repos sorted alphabetically by name
  const entries = [];
  for (const [folderName, childTree] of treeNode.folders.entries()) {
    entries.push({ kind: "folder", name: folderName, node: childTree });
  }
  for (const repo of treeNode.repos) {
    entries.push({ kind: "repo", name: repo.name, repo });
  }
  entries.sort((a, b) => a.name.localeCompare(b.name));

  const childLines = entries.map((entry) =>
    entry.kind === "folder"
      ? renderFolderNode(entry.name, entry.node, level + 1, indent + 4, eol)
      : renderBookmarkNode(entry.repo, level + 1, indent + 4, eol),
  );

  const childrenBlock =
    childLines.length > 0
      ? [`${pad2}<Children>`, ...childLines, `${pad2}</Children>`].join(eol)
      : `${pad2}<Children />`;

  return [
    `${pad}<TreeViewNode xsi:type="BookmarkFolderNode">`,
    `${pad2}<Level>${level}</Level>`,
    `${pad2}<IsExpanded>true</IsExpanded>`,
    `${pad2}<IsLeaf>false</IsLeaf>`,
    `${pad2}<Name>${escapeXml(name)}</Name>`,
    childrenBlock,
    `${pad2}<CanSelect>false</CanSelect>`,
    `${pad2}<HasError>false</HasError>`,
    `${pad}</TreeViewNode>`,
  ].join(eol);
}

export function buildGreposFolderXml(folderName, repos, eol = "\r\n") {
  const tree = buildRepoTree(repos);
  return renderFolderNode(folderName, tree, 0, 2, eol);
}

/**
 * Depth-tracking parser extracting all direct child `<TreeViewNode>...</TreeViewNode>`
 * blocks inside `<ArrayOfTreeViewNode>...</ArrayOfTreeViewNode>` without disturbing
 * untouched XML bytes.
 */
function findTopLevelTreeViewNodes(xml, searchStart, searchEnd) {
  const nodes = [];
  const tagRe = /<\/?TreeViewNode\b[^>]*>/g;
  tagRe.lastIndex = searchStart;

  let depth = 0;
  let currentStart = -1;
  let openTag = "";

  let match;
  while ((match = tagRe.exec(xml)) !== null && match.index < searchEnd) {
    const token = match[0];
    const isClosing = token.startsWith("</");
    const isSelfClosing = !isClosing && /\/>\s*$/.test(token);

    if (isClosing) {
      depth -= 1;
      if (depth === 0 && currentStart !== -1) {
        const endIdx = match.index + token.length;
        nodes.push({
          start: currentStart,
          end: endIdx,
          openTag,
          raw: xml.slice(currentStart, endIdx),
        });
        currentStart = -1;
        openTag = "";
      }
    } else if (isSelfClosing) {
      if (depth === 0) {
        const endIdx = match.index + token.length;
        nodes.push({
          start: match.index,
          end: endIdx,
          openTag: token,
          raw: xml.slice(match.index, endIdx),
        });
      }
    } else {
      if (depth === 0) {
        currentStart = match.index;
        openTag = token;
      }
      depth += 1;
    }
  }

  return nodes;
}

function getDirectNodeName(nodeRaw) {
  // Inspect only text before `<Children` so nested child `<Name>` tags are never matched
  const beforeChildren = nodeRaw.split(/<Children\b/i)[0] || nodeRaw;
  const m = /<Name>([\s\S]*?)<\/Name>/i.exec(beforeChildren);
  return m ? m[1].trim() : "";
}

function isFolderNode(openTag) {
  return /xsi:type\s*=\s*["']BookmarkFolderNode["']/i.test(openTag);
}

/**
 * Idempotently insert or replace the top-level `<TreeViewNode xsi:type="BookmarkFolderNode">`
 * named `folderName` inside SourceTree's `bookmarks.xml`, preserving every other node intact.
 */
export function mergeBookmarksXml(existingXml, folderName, repos) {
  const eol = existingXml.includes("\r\n") ? "\r\n" : "\n";
  const folderXml = buildGreposFolderXml(folderName, repos, eol);

  // Handle self-closing empty <ArrayOfTreeViewNode ... />
  const selfClosingRoot = /<ArrayOfTreeViewNode\b([^>]*?)\s*\/>/i.exec(existingXml);
  if (selfClosingRoot) {
    const attrs = selfClosingRoot[1] || "";
    const replacement =
      `<ArrayOfTreeViewNode${attrs}>${eol}${folderXml}${eol}</ArrayOfTreeViewNode>`;
    return {
      xml:
        existingXml.slice(0, selfClosingRoot.index) +
        replacement +
        existingXml.slice(selfClosingRoot.index + selfClosingRoot[0].length),
      action: "created",
    };
  }

  const openRoot = /<ArrayOfTreeViewNode\b[^>]*>/i.exec(existingXml);
  const closeRootIdx = existingXml.lastIndexOf("</ArrayOfTreeViewNode>");
  if (!openRoot || closeRootIdx === -1) {
    throw new Error("Invalid SourceTree bookmarks.xml: missing <ArrayOfTreeViewNode> root element.");
  }

  const contentStart = openRoot.index + openRoot[0].length;
  const topNodes = findTopLevelTreeViewNodes(existingXml, contentStart, closeRootIdx);
  const escapedTargetName = escapeXml(folderName).toLowerCase();

  const existingMatch = topNodes.find(
    (node) =>
      isFolderNode(node.openTag) && getDirectNodeName(node.raw).toLowerCase() === escapedTargetName,
  );

  if (existingMatch) {
    // Preserve indentation before existing node by trimming leading spaces on the same line
    let replaceStart = existingMatch.start;
    while (replaceStart > contentStart && existingXml[replaceStart - 1] === " ") {
      replaceStart -= 1;
    }
    const updated =
      existingXml.slice(0, replaceStart) + folderXml + existingXml.slice(existingMatch.end);
    return { xml: updated, action: "updated" };
  }

  const beforeClose = existingXml.slice(0, closeRootIdx).replace(/[ \t]*$/, "");
  const needsEol = !beforeClose.endsWith("\n") && !beforeClose.endsWith("\r");
  const updated = `${beforeClose}${needsEol ? eol : ""}${folderXml}${eol}${existingXml.slice(closeRootIdx)}`;
  return { xml: updated, action: "added" };
}

/**
 * Read-only check for whether `SourceTree.exe` is currently running on Windows.
 */
export function isSourcetreeRunning(platform = process.platform) {
  if (platform !== "win32") return false;
  try {
    const res = spawnSync("tasklist", ["/FI", "IMAGENAME eq SourceTree.exe", "/NH"], {
      encoding: "utf8",
      timeout: 3000,
      windowsHide: true,
    });
    if (res.status !== 0) return false;
    return /SourceTree\.exe/i.test(String(res.stdout || ""));
  } catch {
    return false;
  }
}

/**
 * Scan `<root>` for Git repositories and sync them into Sourcetree's `bookmarks.xml`.
 */
export function syncSourcetreeBookmarks(options = {}) {
  const rootDir = path.resolve(options.root || process.cwd());
  const folderName = String(options.folder || "grepos").trim() || "grepos";
  const maxDepth = options.maxDepth ?? 3;
  const repos = discoverGitRepos(rootDir, { maxDepth });
  const bookmarksPath = resolveSourcetreeBookmarksPath(options.bookmarksPath);
  const sourcetreeRunning =
    typeof options.checkRunningFn === "function" ? Boolean(options.checkRunningFn()) : isSourcetreeRunning();

  if (!bookmarksPath || !fs.existsSync(bookmarksPath)) {
    return {
      rootDir,
      folderName,
      repos,
      bookmarksPath,
      backupPath: "",
      action: "skipped-missing-bookmarks",
      sourcetreeRunning,
    };
  }

  if (sourcetreeRunning && !options.force) {
    return {
      rootDir,
      folderName,
      repos,
      bookmarksPath,
      backupPath: "",
      action: "blocked-running",
      sourcetreeRunning: true,
    };
  }

  const stamp = formatBackupTimestamp(options.now || new Date());
  const backupPath = `${bookmarksPath}.bak.${stamp}`;
  fs.copyFileSync(bookmarksPath, backupPath);

  const existingXml = fs.readFileSync(bookmarksPath, "utf8");
  const { xml: mergedXml, action } = mergeBookmarksXml(existingXml, folderName, repos);

  const tmpPath = `${bookmarksPath}.${process.pid}.${Date.now()}.tmp`;
  try {
    fs.writeFileSync(tmpPath, mergedXml, "utf8");
    fs.renameSync(tmpPath, bookmarksPath);
  } catch {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // ignore
    }
    fs.writeFileSync(bookmarksPath, mergedXml, "utf8");
  }

  return {
    rootDir,
    folderName,
    repos,
    bookmarksPath,
    backupPath,
    action,
    sourcetreeRunning,
  };
}
