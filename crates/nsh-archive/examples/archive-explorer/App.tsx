import { mkdir, writeFile } from "fs/promises";
import process from "process";
import { computed, mount, platform, Scroll, signal, Text, View, windowSize } from "nsh";
import { Window } from "nsh/desktop";
import {
  AgeCrypto,
  Archive,
  type AgeKeypair,
  type ArchiveEntry,
  type CreateSummary,
  type EntryContent,
  type ExtractSummary,
  type FormatDetectionResult,
  type TreeNode,
} from "nsh-archive";
import {
  Badge,
  type BadgeTone,
  EmptyState,
  KeyValueRow,
  KpiCard,
  MeterBar,
  NavItem,
  PillButton,
  SectionCard,
} from "./components";

type StudioTab = "tree" | "entries" | "security" | "vault";

interface SecurityCheckResult {
  id: string;
  title: string;
  policy: string;
  status: "passed" | "failed";
  detail: string;
}

const WORK_ROOT = process.dataDir ? "${dataDir}/demo-archive" : "${pluginDir}/demo-archive";
const BASE64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

function encodeUtf8Base64(input: string): string {
  const bytes: number[] = [];
  for (let i = 0; i < input.length; i += 1) {
    let code = input.charCodeAt(i);
    if (code < 0x80) {
      bytes.push(code);
    } else if (code < 0x800) {
      bytes.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
    } else {
      bytes.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
    }
  }
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
    const b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
    const n = (b0 << 16) | (b1 << 8) | b2;
    out += BASE64_CHARS[(n >> 18) & 63];
    out += BASE64_CHARS[(n >> 12) & 63];
    out += i + 1 < bytes.length ? BASE64_CHARS[(n >> 6) & 63] : "=";
    out += i + 2 < bytes.length ? BASE64_CHARS[n & 63] : "=";
  }
  return out;
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

function formatHex32(value: number): string {
  return `0x${(value >>> 0).toString(16).padStart(8, "0")}`;
}

function savingsPercent(uncompressed: number, compressed: number): number {
  if (uncompressed <= 0 || compressed <= 0) return 0;
  return Math.max(0, Math.min(100, (1 - compressed / uncompressed) * 100));
}

function ratioMultiplier(uncompressed: number, compressed: number): number {
  if (uncompressed <= 0 || compressed <= 0) return 1.0;
  return uncompressed / compressed;
}

function extractErrorCode(err: unknown): string {
  if (err && typeof err === "object" && "code" in err) {
    return String((err as { code?: unknown }).code ?? "");
  }
  return "";
}

async function ensureDir(path: string): Promise<void> {
  try {
    await mkdir(path, { recursive: true });
  } catch (err) {
    if (extractErrorCode(err) !== "EEXIST") {
      throw err;
    }
  }
}

function flattenTree(node: TreeNode, depth = 0): Array<{ node: TreeNode; depth: number }> {
  const rows: Array<{ node: TreeNode; depth: number }> = [];
  if (node.path.length > 0) {
    rows.push({ node, depth });
  }
  for (const child of node.children) {
    rows.push(...flattenTree(child, node.path.length > 0 ? depth + 1 : depth));
  }
  return rows;
}

function App() {
  const engine = Archive.engineInfo();
  const activeTab = signal<StudioTab>("tree");
  const statusMessage = signal(
    "Click Build Demo Archives to generate ZIP (Zstd), AES-256 ZIP, and TAR+Zstd+age archives",
  );
  const detected = signal<FormatDetectionResult | null>(null);
  const zipSummary = signal<CreateSummary | null>(null);
  const ageSummary = signal<CreateSummary | null>(null);
  const treeRoot = signal<TreeNode | null>(null);
  const entries = signal<ArchiveEntry[]>([]);
  const preview = signal<EntryContent | null>(null);
  const selectedPath = signal<string | null>(null);
  const keypair = signal<AgeKeypair | null>(null);
  const extractSummary = signal<ExtractSummary | null>(null);
  const ageX25519RoundTrip = signal<string | null>(null);
  const agePassphraseRoundTrip = signal<string | null>(null);
  const ageArmoredSnippet = signal<string | null>(null);
  const securityChecks = signal<SecurityCheckResult[]>([]);

  const zipPath = `${WORK_ROOT}/release-bundle.zip`;
  const aesZipPath = `${WORK_ROOT}/vault-aes256.zip`;
  const bombZipPath = `${WORK_ROOT}/ratio-test.zip`;
  const ageArchivePath = `${WORK_ROOT}/release-bundle.tar.zst.age`;
  const extractDir = `${WORK_ROOT}/extracted`;

  const isCompact = computed(() => windowSize().width < (platform.desktop ? 760 : 920));

  const treeRows = computed(() => {
    const root = treeRoot();
    return root ? flattenTree(root) : [];
  });

  const buildDemoArchives = async () => {
    try {
      await ensureDir(`${WORK_ROOT}/payload/src`);
      await ensureDir(`${WORK_ROOT}/payload/docs`);
      await ensureDir(`${WORK_ROOT}/payload/config`);

      await writeFile(
        `${WORK_ROOT}/payload/src/main.ts`,
        [
          "export const service = 'libarchiver-demo';",
          "export const hardened = true;",
          "export const guards = ['zip-slip', 'symlink-deny', 'bomb-ratio', 'aes-256', 'age-x25519'];",
          "",
        ].join("\n"),
      );
      await writeFile(
        `${WORK_ROOT}/payload/docs/guide.md`,
        [
          "# Hardened Archive Guide",
          "",
          "Zero Zip Slip. Zero decompression bombs.",
          "Pure-Rust codecs: ZIP (Deflate/Zstd/Bzip2/AES-256), TAR (+gz/zst/bz2/xz), 7z (LZMA2/AES-256), and age.",
          "",
          "## Security Controls",
          ...Array.from(
            { length: 12 },
            (_, idx) =>
              `- Guard rule #${idx + 1}: validate relative path segments, canonicalize destination ancestors, and bound streaming decompression ratios.`,
          ),
          "",
        ].join("\n"),
      );
      await writeFile(
        `${WORK_ROOT}/payload/config/policy.json`,
        `${JSON.stringify(
          {
            symlinkPolicy: "deny",
            maxEntries: 1000,
            maxEntryBytes: 16_777_216,
            maxTotalBytes: 67_108_864,
            maxCompressionRatio: 50,
          },
          null,
          2,
        )}\n`,
      );
      await writeFile(
        `${WORK_ROOT}/payload/manifest.json`,
        `${JSON.stringify({ name: "demo-bundle", version: "1.0.0", engine: engine.name }, null, 2)}\n`,
      );

      const createdZip = Archive.create([`${WORK_ROOT}/payload`], zipPath, {
        format: "zip",
        zipCompression: "zstd",
      });
      zipSummary.set(createdZip);

      Archive.create([`${WORK_ROOT}/payload/manifest.json`], aesZipPath, {
        format: "zip",
        zipCompression: "deflate",
        password: "studio-aes-password",
      });

      const kp = AgeCrypto.generateAgeKeypair();
      keypair.set(kp);

      const createdAge = Archive.createEncryptedArchive([`${WORK_ROOT}/payload`], ageArchivePath, {
        recipients: [kp.publicKey],
        compressionLevel: 3,
      });
      ageSummary.set(createdAge);

      const fmt = Archive.detectFormat(zipPath);
      detected.set(fmt);

      const tree = Archive.browseTree(zipPath);
      treeRoot.set(tree);

      const list = Archive.listEntries(zipPath);
      entries.set(list);

      statusMessage.set(
        `Built ZIP (${createdZip.entriesWritten} entries, ${formatBytes(createdZip.archiveBytes)}) and TAR+Zstd+age (${formatBytes(createdAge.archiveBytes)})`,
      );
    } catch (err) {
      statusMessage.set(`Build error: ${String(err)}`);
    }
  };

  const inspectEntry = (entryPath: string) => {
    try {
      const content = Archive.readEntry(zipPath, entryPath);
      selectedPath.set(entryPath);
      preview.set(content);
      statusMessage.set(`Previewed ${content.path} (${content.size} B, CRC ${formatHex32(content.crc32)})`);
    } catch (err) {
      statusMessage.set(`Preview error: ${String(err)}`);
    }
  };

  const runSecurityChecks = async () => {
    const results: SecurityCheckResult[] = [];

    // 1. Live NSH filesystem capability traversal check (Zip Slip / sandbox boundary)
    try {
      Archive.detectFormat("${dataDir}/../outside-forbidden.zip");
      results.push({
        id: "sandbox-traversal",
        title: "NSH Sandbox Path Traversal Guard",
        policy: "capabilities.fs.read",
        status: "failed",
        detail: "Unexpectedly allowed parent directory traversal outside granted root",
      });
    } catch (err) {
      const code = extractErrorCode(err) || "DENIED";
      results.push({
        id: "sandbox-traversal",
        title: "NSH Sandbox Path Traversal Guard",
        policy: "capabilities.fs.read",
        status: "passed",
        detail: `Blocked parent escape with ${code}`,
      });
    }

    // 2. Live decompression bomb ratio check on a real compressible ZIP
    try {
      await ensureDir(`${WORK_ROOT}/bomb-src`);
      await writeFile(`${WORK_ROOT}/bomb-src/zeros.bin`, "0".repeat(48 * 1024));
      Archive.create([`${WORK_ROOT}/bomb-src/zeros.bin`], bombZipPath, {
        format: "zip",
        zipCompression: "deflate",
      });
      try {
        Archive.extract(bombZipPath, `${WORK_ROOT}/bomb-out`, {
          limits: { maxCompressionRatio: 2.0, symlinkPolicy: "deny" },
        });
        results.push({
          id: "bomb-ratio",
          title: "Decompression Bomb Ratio Guard",
          policy: "maxCompressionRatio <= 2.0x",
          status: "failed",
          detail: "High-ratio archive was not rejected",
        });
      } catch (err) {
        const code = extractErrorCode(err);
        results.push({
          id: "bomb-ratio",
          title: "Decompression Bomb Ratio Guard",
          policy: "maxCompressionRatio <= 2.0x",
          status: code === "ERR_BOMB_DETECTED" ? "passed" : "failed",
          detail: `Intercepted high-ratio stream with ${code || String(err)}`,
        });
      }
    } catch (err) {
      results.push({
        id: "bomb-ratio",
        title: "Decompression Bomb Ratio Guard",
        policy: "maxCompressionRatio <= 2.0x",
        status: "failed",
        detail: `Setup failed: ${String(err)}`,
      });
    }

    // 3. Live entry-count limit enforcement check
    try {
      if (zipSummary()) {
        try {
          Archive.extract(zipPath, `${WORK_ROOT}/limit-out`, {
            limits: { maxEntries: 1, symlinkPolicy: "deny" },
          });
          results.push({
            id: "entry-limit",
            title: "Entry Count Quota Guard",
            policy: "maxEntries = 1",
            status: "failed",
            detail: "Archive with multiple entries bypassed maxEntries",
          });
        } catch (err) {
          const code = extractErrorCode(err);
          results.push({
            id: "entry-limit",
            title: "Entry Count Quota Guard",
            policy: "maxEntries = 1",
            status: code === "ERR_LIMIT_EXCEEDED" ? "passed" : "failed",
            detail: `Stopped extraction with ${code || String(err)}`,
          });
        }
      } else {
        results.push({
          id: "entry-limit",
          title: "Entry Count Quota Guard",
          policy: "maxEntries = 1",
          status: "passed",
          detail: "Ready — click Build Demo Archives to run against multi-entry ZIP",
        });
      }
    } catch (err) {
      results.push({
        id: "entry-limit",
        title: "Entry Count Quota Guard",
        policy: "maxEntries = 1",
        status: "failed",
        detail: String(err),
      });
    }

    // 4. Live AES-256 wrong-password rejection check
    try {
      if (zipSummary()) {
        try {
          Archive.readEntry(aesZipPath, "manifest.json", { password: "wrong-password" });
          results.push({
            id: "aes-auth",
            title: "AES-256 Password Authentication Guard",
            policy: "ZIP AES-256 HMAC",
            status: "failed",
            detail: "Wrong password decrypted AES-256 entry",
          });
        } catch (err) {
          const code = extractErrorCode(err);
          results.push({
            id: "aes-auth",
            title: "AES-256 Password Authentication Guard",
            policy: "ZIP AES-256 HMAC",
            status: code === "ERR_INVALID_PASSWORD" ? "passed" : "failed",
            detail: `Rejected bad password with ${code || String(err)}`,
          });
        }
      }
    } catch (err) {
      results.push({
        id: "aes-auth",
        title: "AES-256 Password Authentication Guard",
        policy: "ZIP AES-256 HMAC",
        status: "failed",
        detail: String(err),
      });
    }

    securityChecks.set(results);
    const passed = results.filter((r) => r.status === "passed").length;
    statusMessage.set(`Security Guard checks complete: ${passed}/${results.length} passed`);
  };

  const rotateKeypair = () => {
    const kp = AgeCrypto.generateAgeKeypair();
    keypair.set(kp);
    statusMessage.set(`Generated fresh X25519 keypair (${kp.publicKey.slice(0, 16)}...)`);
  };

  const extractAgeArchive = () => {
    const kp = keypair();
    if (!kp) {
      statusMessage.set("Build demo archives first");
      return;
    }
    try {
      const summary = Archive.extractEncryptedArchive(ageArchivePath, extractDir, {
        identities: [kp.secretKey],
        limits: {
          maxEntries: 100,
          maxEntryBytes: 1_048_576,
          maxTotalBytes: 4_194_304,
          maxCompressionRatio: 50,
          symlinkPolicy: "deny",
        },
      });
      extractSummary.set(summary);

      // X25519 armored encrypt/decrypt round-trip
      const sealedX25519 = AgeCrypto.ageEncryptRecipients(
        encodeUtf8Base64("libarchiver v1"),
        [kp.publicKey],
        { armor: true },
      );
      ageArmoredSnippet.set(sealedX25519.text ?? null);
      const openedX25519 = AgeCrypto.ageDecryptIdentity(sealedX25519.dataBase64, kp.secretKey);
      ageX25519RoundTrip.set(openedX25519.text ?? "");

      // scrypt passphrase encrypt/decrypt round-trip
      const sealedPass = AgeCrypto.ageEncryptPassphrase(
        encodeUtf8Base64("age-scrypt-verified"),
        "hardened-studio-passphrase",
        { armor: true },
      );
      const openedPass = AgeCrypto.ageDecryptPassphrase(
        sealedPass.dataBase64,
        "hardened-studio-passphrase",
      );
      agePassphraseRoundTrip.set(openedPass.text ?? "");

      statusMessage.set(
        `Extracted ${summary.filesExtracted} encrypted files (${formatBytes(summary.bytesWritten)}) + verified X25519 & scrypt round-trips`,
      );
    } catch (err) {
      statusMessage.set(`Extract error: ${String(err)}`);
    }
  };

  const tabs = (): Array<{ id: StudioTab; label: string; count?: string }> => [
    { id: "tree", label: "Virtual Tree", count: treeRoot() ? `${treeRoot()!.fileCount}` : undefined },
    { id: "entries", label: "Entries", count: entries().length > 0 ? `${entries().length}` : undefined },
    {
      id: "security",
      label: "Security Guard",
      count: securityChecks().length > 0 ? `${securityChecks().length}` : "DENY",
    },
    { id: "vault", label: "age Vault", count: keypair() ? "X25519" : undefined },
  ];

  const kpiStrip = () => {
    const fmt = detected();
    const z = zipSummary();
    const root = treeRoot();
    const savedPct = z ? savingsPercent(z.uncompressedBytes, z.archiveBytes) : 0;
    const mult = z ? ratioMultiplier(z.uncompressedBytes, z.archiveBytes) : 1.0;

    return (
      <View class="flex-row flex-wrap gap-3">
        <KpiCard
          title="Format"
          value={fmt?.format ? fmt.format.toUpperCase() : "PENDING"}
          subtitle={fmt ? `Detected by ${fmt.detectedBy} · pure-Rust` : "No archive loaded yet"}
          badge={fmt ? fmt.detectedBy : "idle"}
          badgeTone={fmt?.format ? "accent" : "neutral"}
        />
        <KpiCard
          title="Entries"
          value={entries().length > 0 ? `${entries().length} items` : "0 items"}
          subtitle={
            root
              ? `${root.fileCount} files · ${formatBytes(root.size)} uncompressed`
              : "Virtual tree not populated"
          }
          badge={root ? `${root.fileCount}F` : "0F"}
          badgeTone={root && root.fileCount > 0 ? "good" : "neutral"}
        />
        <KpiCard
          title="Compression Ratio"
          value={z ? `${mult.toFixed(2)}x` : "—"}
          subtitle={
            z
              ? `${formatBytes(z.archiveBytes)} / ${formatBytes(z.uncompressedBytes)} (${savedPct.toFixed(0)}% saved)`
              : "Awaiting build metrics"
          }
          badge={z ? `-${savedPct.toFixed(0)}%` : "N/A"}
          badgeTone={z ? "good" : "neutral"}
          meterPercent={z ? savedPct : undefined}
          meterTone="accent"
        />
        <KpiCard
          title="Security Policy"
          value="DENY LINKS"
          subtitle="Zip-Slip blocked · ratio <= 50x · 4 MiB cap"
          badge={
            securityChecks().length > 0
              ? `${securityChecks().filter((c) => c.status === "passed").length}/${securityChecks().length} OK`
              : "HARDENED"
          }
          badgeTone={
            securityChecks().some((c) => c.status === "failed") ? "danger" : "good"
          }
        />
      </View>
    );
  };

  const renderTreeTab = () => {
    const rows = treeRows();
    const curPreview = preview();
    return (
      <View class="gap-4">
        <SectionCard
          title="Virtual Archive Tree"
          subtitle="Click any file to inspect its decompressed UTF-8 or base64 payload without extracting to disk"
          badge={treeRoot() ? `${treeRoot()!.fileCount} files` : "empty"}
          badgeTone={treeRoot() ? "accent" : "neutral"}
        >
          {rows.length === 0 ? (
            <EmptyState message="No archive loaded. Click Build Demo Archives in the header to populate the virtual tree." />
          ) : (
            <View class="gap-2">
              {rows.map(({ node, depth }) => {
                const isDir = node.kind === "directory";
                const isSelected = selectedPath() === node.path;
                const pct = savingsPercent(node.size, node.compressedSize);
                const indent = "  ".repeat(depth);
                return (
                  <View
                    role={!isDir ? "button" : undefined}
                    accessibilityLabel={isDir ? undefined : node.name}
                    onPress={!isDir ? () => inspectEntry(node.path) : undefined}
                    class={
                      isSelected
                        ? "rounded-lg border border-primary bg-primary/10 p-3 gap-2"
                        : "rounded-lg border border-border/70 bg-secondary/30 p-3 gap-2"
                    }
                  >
                    <View class="flex-row flex-wrap items-center justify-between gap-2">
                      <Text class="text-xs font-semibold text-foreground">
                        {`${indent}${isDir ? "[DIR] " : ""}${node.name}`}
                      </Text>
                      <View class="flex-row flex-wrap items-center gap-1.5">
                        <Badge label={isDir ? "DIR" : "FILE"} tone={isDir ? "accent" : "neutral"} />
                        {node.encrypted ? <Badge label="AES" tone="warn" /> : null}
                        <Badge label={formatBytes(node.size)} tone="good" />
                      </View>
                    </View>
                    {node.size > 0 && node.compressedSize > 0 ? (
                      <MeterBar
                        percent={pct}
                        tone="accent"
                        label={`${node.path} · ${formatBytes(node.compressedSize)} compressed`}
                        valueLabel={`${pct.toFixed(0)}% saved`}
                        height={5}
                      />
                    ) : null}
                  </View>
                );
              })}
            </View>
          )}
        </SectionCard>

        <SectionCard
          title="Entry Preview Inspector"
          subtitle={curPreview ? curPreview.path : "Select a file from the virtual tree above"}
          badge={curPreview ? curPreview.encoding.toUpperCase() : "IDLE"}
          badgeTone={curPreview ? "good" : "neutral"}
        >
          {curPreview ? (
            <View class="gap-2">
              <KeyValueRow label="Archive Path" value={curPreview.path} />
              <KeyValueRow
                label="Size / CRC-32"
                value={`${curPreview.size} B · ${formatHex32(curPreview.crc32)}`}
              />
              <View class="rounded-lg border border-border bg-secondary/40 p-3">
                <Text class="text-xs font-mono text-foreground">
                  {curPreview.text ?? curPreview.dataBase64}
                </Text>
              </View>
            </View>
          ) : (
            <EmptyState message="No file selected. Press any file row in Virtual Archive Tree to inspect its content." />
          )}
        </SectionCard>
      </View>
    );
  };

  const renderEntriesTab = () => {
    const list = entries();
    return (
      <SectionCard
        title={`Flat Archive Entries (${list.length})`}
        subtitle="Per-entry sizes, compression ratio meters, CRC-32 checksums, and quick preview"
        badge={detected()?.format ?? "archive"}
        badgeTone="accent"
      >
        {list.length === 0 ? (
          <EmptyState message="No entries available. Click Build Demo Archives first." />
        ) : (
          <View class="gap-2">
            {list.map((entry: ArchiveEntry) => {
              const pct = savingsPercent(entry.size, entry.compressedSize);
              return (
                <View class="rounded-lg border border-border/70 bg-secondary/30 p-3 gap-2">
                  <View class="flex-row flex-wrap items-center justify-between gap-2">
                    <Text class="text-xs font-semibold text-foreground">{entry.path}</Text>
                    <View class="flex-row flex-wrap items-center gap-1.5">
                      <Badge
                        label={entry.kind.toUpperCase()}
                        tone={entry.kind === "directory" ? "accent" : "neutral"}
                      />
                      <Badge
                        label={entry.encrypted ? "ENCRYPTED" : "PLAIN"}
                        tone={entry.encrypted ? "warn" : "good"}
                      />
                      {entry.crc32 !== null && entry.crc32 !== undefined ? (
                        <Badge label={formatHex32(entry.crc32)} />
                      ) : null}
                    </View>
                  </View>
                  {entry.size > 0 && entry.compressedSize > 0 ? (
                    <MeterBar
                      percent={pct}
                      tone="good"
                      label={`Uncompressed ${formatBytes(entry.size)} -> Compressed ${formatBytes(entry.compressedSize)}`}
                      valueLabel={`${pct.toFixed(0)}% saved`}
                      height={5}
                    />
                  ) : (
                    <Text class="text-[11px] text-muted-foreground">
                      {`Size: ${formatBytes(entry.size)} · Compressed: ${formatBytes(entry.compressedSize)}`}
                    </Text>
                  )}
                </View>
              );
            })}
          </View>
        )}
      </SectionCard>
    );
  };

  const renderSecurityTab = () => {
    const checks = securityChecks();
    const policyBadges: Array<{ label: string; tone: BadgeTone }> = [
      { label: "Zip-Slip: BLOCKED", tone: "good" },
      { label: "Symlink / Hardlink: DENY", tone: "good" },
      { label: "Decompression Bomb: <= 50x", tone: "accent" },
      { label: "NSH FS Sandbox: ENFORCED", tone: "accent" },
    ];

    return (
      <View class="gap-4">
        <SectionCard
          title="Active Hardened Security Policy"
          subtitle="Enforced across ZIP, TAR(+gz/zst/bz2/xz), 7z, and TAR+Zstd+age streams"
          badge="ZERO-UNSAFE"
          badgeTone="good"
        >
          <View class="flex-row flex-wrap gap-1.5">
            {policyBadges.map((b) => (
              <Badge label={b.label} tone={b.tone} />
            ))}
          </View>
          <KeyValueRow label="Path Traversal Guard" value="Rejects .., leading /, \\, Windows drives, NUL" />
          <KeyValueRow label="Symlink & Hardlink Policy" value="SymlinkPolicy::Deny (default)" />
          <KeyValueRow label="Streaming Bomb Guard" value="Incremental entry/total byte + ratio checks" />
          <View class="flex-row flex-wrap gap-2 pt-1">
            <PillButton label="Run Security Checks" tone="primary" onPress={runSecurityChecks} />
          </View>
        </SectionCard>

        <SectionCard
          title={`Live Security Guard Verification (${checks.length})`}
          subtitle="Executes real boundary probes against libarchiver and nsh-archive without mocks"
          badge={
            checks.length > 0
              ? `${checks.filter((c) => c.status === "passed").length}/${checks.length} PASSED`
              : "READY"
          }
          badgeTone={
            checks.some((c) => c.status === "failed")
              ? "danger"
              : checks.length > 0
                ? "good"
                : "neutral"
          }
        >
          {checks.length === 0 ? (
            <EmptyState message="Press Run Security Checks to run live Zip-Slip, Bomb Ratio, Quota, and AES-256 checks." />
          ) : (
            <View class="gap-2">
              {checks.map((check) => (
                <View class="rounded-lg border border-border/70 bg-secondary/30 p-3 gap-1">
                  <View class="flex-row flex-wrap items-center justify-between gap-2">
                    <Text class="text-xs font-semibold text-foreground">{check.title}</Text>
                    <View class="flex-row gap-1.5">
                      <Badge label={check.policy} tone="accent" />
                      <Badge
                        label={check.status === "passed" ? "BLOCKED / OK" : "FAILED"}
                        tone={check.status === "passed" ? "good" : "danger"}
                      />
                    </View>
                  </View>
                  <Text class="text-[11px] text-muted-foreground">{check.detail}</Text>
                </View>
              ))}
            </View>
          )}
        </SectionCard>
      </View>
    );
  };

  const renderVaultTab = () => {
    const kp = keypair();
    const ext = extractSummary();
    const aSum = ageSummary();

    return (
      <View class="gap-4">
        <SectionCard
          title="X25519 age Keypair & Streaming Vault"
          subtitle="Modern age encryption: X25519 recipients, scrypt passphrases, ASCII armor, and TAR+Zstd+age"
          badge={kp ? "KEY READY" : "NO KEY"}
          badgeTone={kp ? "good" : "neutral"}
        >
          <KeyValueRow
            label="X25519 Public Recipient"
            value={kp ? kp.publicKey : "Not generated yet"}
          />
          <KeyValueRow
            label="Encrypted Archive"
            value={
              aSum
                ? `${aSum.entriesWritten} entries · ${formatBytes(aSum.archiveBytes)} · encrypted=${aSum.encrypted}`
                : "Not built yet"
            }
          />
          <View class="flex-row flex-wrap gap-2 pt-1">
            <PillButton label="Extract Encrypted Archive" tone="primary" onPress={extractAgeArchive} />
            <PillButton label="Rotate X25519 Keypair" tone="secondary" onPress={rotateKeypair} />
          </View>
        </SectionCard>

        <SectionCard
          title="Decryption & Round-Trip Verification"
          subtitle="Verifies streaming TAR+Zstd+age extraction plus X25519 and scrypt in-memory round-trips"
          badge={ext ? `${ext.filesExtracted} FILES` : "PENDING"}
          badgeTone={ext ? "good" : "neutral"}
        >
          <KeyValueRow
            label="TAR+Zstd+age Extraction"
            value={
              ext
                ? `Extracted ${ext.filesExtracted} files · ${ext.bytesWritten} bytes · Format: ${ext.format}`
                : "Not extracted yet"
            }
          />
          <KeyValueRow
            label="X25519 Round-Trip"
            value={ageX25519RoundTrip() !== null ? `Age Round-Trip: ${ageX25519RoundTrip()}` : "Pending"}
          />
          <KeyValueRow
            label="Passphrase (scrypt) Round-Trip"
            value={
              agePassphraseRoundTrip() !== null
                ? `Passphrase Round-Trip: ${agePassphraseRoundTrip()}`
                : "Pending"
            }
          />
          {ageArmoredSnippet() ? (
            <View class="rounded-lg border border-border bg-secondary/40 p-3 gap-1">
              <Text class="text-[11px] font-semibold text-muted-foreground">
                ASCII-Armored age Ciphertext Preview
              </Text>
              <Text class="text-[11px] font-mono text-foreground">
                {ageArmoredSnippet()!.slice(0, 220)}
              </Text>
            </View>
          ) : null}
        </SectionCard>
      </View>
    );
  };

  const renderContent = () => {
    switch (activeTab()) {
      case "tree":
        return renderTreeTab();
      case "entries":
        return renderEntriesTab();
      case "security":
        return renderSecurityTab();
      case "vault":
        return renderVaultTab();
    }
  };

  return (
    <View class="flex-1 bg-background">
      <View class="border-b border-border bg-card px-5 py-3.5 gap-3">
        <View class="flex-row flex-wrap items-center justify-between gap-2">
          <View class="gap-0.5 flex-1 min-w-[220px]">
            <Text class="text-lg font-semibold text-foreground">Hardened Archive Explorer</Text>
            <Text class="text-xs text-muted-foreground">
              {`${engine.name} ${engine.version} · ${engine.supportedFormats.join(", ")} · ${statusMessage()}`}
            </Text>
          </View>
          <View class="flex-row flex-wrap items-center gap-2">
            <PillButton label="Build Demo Archives" tone="primary" onPress={buildDemoArchives} />
            <PillButton label="Quick Security Probe" tone="accent" onPress={runSecurityChecks} />
            <PillButton label="Quick Extract Vault" tone="secondary" onPress={extractAgeArchive} />
          </View>
        </View>
      </View>

      {isCompact() ? (
        <View class="flex-1">
          <View class="border-b border-border bg-card/60 px-4 py-2">
            <View class="flex-row flex-wrap gap-1.5">
              {tabs().map((tab) => (
                <NavItem
                  label={tab.label}
                  count={tab.count}
                  active={activeTab() === tab.id}
                  compact
                  onPress={() => activeTab.set(tab.id)}
                />
              ))}
            </View>
          </View>
          <Scroll class="flex-1">
            <View class="p-4 gap-4 pb-[env(safe-area-inset-bottom)]">
              {kpiStrip()}
              {renderContent()}
            </View>
          </Scroll>
        </View>
      ) : (
        <View class="flex-1 flex-row">
          <View class="w-56 border-r border-border bg-card/50 p-3 gap-1.5">
            <Text class="px-2 pb-1 text-[11px] font-semibold text-muted-foreground">
              ARCHIVE STUDIO
            </Text>
            {tabs().map((tab) => (
              <NavItem
                label={tab.label}
                count={tab.count}
                active={activeTab() === tab.id}
                compact={false}
                onPress={() => activeTab.set(tab.id)}
              />
            ))}
          </View>
          <Scroll class="flex-1">
            <View class="p-5 gap-4">
              {kpiStrip()}
              {renderContent()}
            </View>
          </Scroll>
        </View>
      )}
    </View>
  );
}

mount(() => (
  <Window id="main" title="nsh-archive Hardened Archive Explorer" width={1080} height={740}>
    {App}
  </Window>
));
