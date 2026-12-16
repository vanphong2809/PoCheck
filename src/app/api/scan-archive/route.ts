import { DEFAULT_SCAN_SETTINGS } from "@/config/defaultRulesConfig";
import { readLocalArchiveBufferToVirtualRepo } from "@/engine/ingestion/archiveReader";
import { runScanOnVirtualRepo, type ScanStreamEvent } from "@/engine/orchestrator";
import type { ScanSettings } from "@/types/scan";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const MAX_UPLOAD_BYTES = 100 * 1024 * 1024; // 100 MB compressed archive upload cap

export async function POST(request: Request) {
  let formData: FormData;
  try {
    formData = await request.formData();
  } catch {
    return Response.json(
      { error: "Yêu cầu tải tệp không hợp lệ (cần multipart/form-data)." },
      { status: 400 }
    );
  }

  const fileField = formData.get("file");
  if (!(fileField instanceof File)) {
    return Response.json(
      { error: "Vui lòng chọn tệp nén (.zip, .tar.gz hoặc .tgz) để quét." },
      { status: 400 }
    );
  }

  if (fileField.size === 0) {
    return Response.json({ error: "Tệp nén rỗng (0 byte)." }, { status: 400 });
  }
  if (fileField.size > MAX_UPLOAD_BYTES) {
    return Response.json(
      { error: "Tệp tải lên vượt quá giới hạn an toàn 100 MB." },
      { status: 413 }
    );
  }

  let partialSettings: Partial<ScanSettings> = {};
  const settingsRaw = formData.get("settings");
  if (typeof settingsRaw === "string" && settingsRaw.trim()) {
    try {
      partialSettings = JSON.parse(settingsRaw) as Partial<ScanSettings>;
    } catch {
      // Ignore malformed settings JSON and fall back to defaults
    }
  }

  const mergedSettings: ScanSettings = {
    ...DEFAULT_SCAN_SETTINGS,
    ...partialSettings,
  };

  const fileName = fileField.name || "archive.zip";
  const fileBuffer = Buffer.from(await fileField.arrayBuffer());
  const encoder = new TextEncoder();

  const stream = new ReadableStream<Uint8Array>({
    async start(controller) {
      const sendEvent = (event: ScanStreamEvent) => {
        try {
          controller.enqueue(encoder.encode(`data: ${JSON.stringify(event)}\n\n`));
        } catch {
          // Client disconnected
        }
      };

      try {
        sendEvent({ type: "meta", repoTitle: `local/${fileName}`, branch: "local" });
        sendEvent({ type: "layer", layer: 1, status: "running" });
        sendEvent({ type: "progress", progress: 10 });
        sendEvent({
          type: "log",
          text: `[L1] Đọc tệp nén cục bộ "${fileName}" (${(fileBuffer.length / 1024).toFixed(1)} KB) trực tiếp vào RAM (0 byte ghi ổ cứng)...`,
          tone: "normal",
        });

        const virtualRepo = await readLocalArchiveBufferToVirtualRepo(fileBuffer, fileName);

        sendEvent({
          type: "meta",
          repoTitle: virtualRepo.metadata.fullName,
          branch: "local",
        });
        sendEvent({
          type: "log",
          text: `[L1] Bung nén ảo thành công ${virtualRepo.files.length} tệp trên RAM (${(virtualRepo.totalBytes / 1024).toFixed(1)} KB) • Ngôn ngữ chính: ${virtualRepo.metadata.primaryLanguage}.`,
          tone: "info",
        });
        for (const warn of virtualRepo.warnings.slice(0, 2)) {
          sendEvent({
            type: "log",
            text: `[L1] Lưu ý gói nén: ${warn}`,
            tone: "warn",
          });
        }

        await runScanOnVirtualRepo(virtualRepo, mergedSettings, {
          onEvent: sendEvent,
        });
      } catch (err) {
        const message =
          err instanceof Error
            ? err.message
            : "Không thể giải nén hoặc quét tệp nén đã tải lên.";
        sendEvent({ type: "error", message });
      } finally {
        try {
          controller.close();
        } catch {
          // Already closed
        }
      }
    },
  });

  return new Response(stream, {
    headers: {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
    },
  });
}
