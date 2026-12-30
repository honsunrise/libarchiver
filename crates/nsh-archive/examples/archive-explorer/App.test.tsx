import process from "process";
import { expect, open, test } from "nsh/test";

const hostPlatform =
  process.platform === "macos" || process.platform === "windows" || process.platform === "linux"
    ? process.platform
    : "linux";

test("builds archives, browses virtual tree, runs live security guards, and verifies age vault", async () => {
  const app = await open("./App.tsx", { platform: hostPlatform, width: 1080, height: 740 });

  await app.waitFor("text:Hardened Archive Explorer");

  // 1. Build real ZIP (Zstd), AES-256 ZIP, and TAR+Zstd+age archives
  await app.press("Build Demo Archives");
  await app.waitUntil(
    () => app.texts().some((line) => line === "ZIP") && app.texts().some((line) => line === "magic"),
    { timeout: 10_000 },
  );

  // 2. Verify virtual tree renders folders and files with compression bars
  expect(app.texts().some((line) => line.includes("[DIR] payload"))).toBe(true);
  expect(app.texts().some((line) => line.includes("guide.md"))).toBe(true);

  // Preview a file directly from the virtual tree
  await app.press("guide.md");
  await app.waitUntil(
    () => app.texts().some((line) => line.includes("Zero Zip Slip. Zero decompression bombs.")),
    { timeout: 5_000 },
  );

  // 3. Switch to Entries tab and inspect flat metadata
  await app.press("Entries");
  await app.waitUntil(
    () => app.texts().some((line) => line === "payload/src/main.ts"),
    { timeout: 5_000 },
  );

  // 4. Switch to Security Guard tab and run live boundary probes
  await app.press("Security Guard");
  await app.press("Run Security Checks");
  await app.waitUntil(
    () =>
      app.texts().some((line) => line.includes("ERR_BOMB_DETECTED")) &&
      app.texts().some((line) => line.includes("ERR_LIMIT_EXCEEDED")) &&
      app.texts().some((line) => line.includes("ERR_INVALID_PASSWORD")),
    { timeout: 10_000 },
  );

  // 5. Switch to age Vault tab and verify TAR+Zstd+age extraction + X25519 & scrypt round-trips
  await app.press("age Vault");
  await app.press("Extract Encrypted Archive");
  await app.waitUntil(
    () =>
      app.texts().some((line) => line.includes("Extracted 4 files")) &&
      app.texts().some((line) => line.includes("Age Round-Trip: libarchiver v1")) &&
      app.texts().some((line) => line.includes("Passphrase Round-Trip: age-scrypt-verified")),
    { timeout: 10_000 },
  );
});
