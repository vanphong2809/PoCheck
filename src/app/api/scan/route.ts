import { z } from "zod";
import { DEFAULT_SCAN_SETTINGS } from "@/config/defaultRulesConfig";
import { scanGitHubRepository, type ScanStreamEvent } from "@/engine/orchestrator";
import type { ScanSettings } from "@/types/scan";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const ScanRequestSchema = z.object({
  repoUrl: z.string().min(3, "Vui lòng nhập đường dẫn repository GitHub."),
  branch: z.string().optional(),
  settings: z
    .object({
      aiEnabled: z.boolean().optional(),
      geminiApiKey: z.string().optional(),
      geminiModel: z.string().optional(),
      customGeminiModel: z.string().optional(),
      githubToken: z.string().optional(),
      enableAutoRunHooks: z.boolean().optional(),
      enableOsvAndTyposquatting: z.boolean().optional(),
      enableForkDiff: z.boolean().optional(),
      entropyThreshold: z.number().min(3).max(8).optional(),
      sensitiveDomains: z.string().optional(),
    })
    .optional(),
});

export async function POST(request: Request) {
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return Response.json(
      { error: "Dữ liệu yêu cầu không phải JSON hợp lệ." },
      { status: 400 }
    );
  }

  const parsed = ScanRequestSchema.safeParse(body);
  if (!parsed.success) {
    return Response.json(
      { error: parsed.error.issues[0]?.message ?? "Tham số quét không hợp lệ." },
      { status: 400 }
    );
  }

  const { repoUrl, branch, settings: partialSettings } = parsed.data;
  const mergedSettings: ScanSettings = {
    ...DEFAULT_SCAN_SETTINGS,
    ...(partialSettings ?? {}),
  };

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
        await scanGitHubRepository(repoUrl, branch?.trim() || undefined, mergedSettings, {
          onEvent: sendEvent,
        });
      } catch (err) {
        const message =
          err instanceof Error
            ? err.message
            : "Đã xảy ra lỗi không xác định khi quét repository.";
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
