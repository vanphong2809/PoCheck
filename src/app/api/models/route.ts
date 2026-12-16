import { z } from "zod";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const ModelsRequestSchema = z.object({
  apiKey: z.string().optional(),
});

interface GoogleModelsResponse {
  models?: Array<{
    name?: string;
    displayName?: string;
    supportedGenerationMethods?: string[];
  }>;
  error?: { message?: string };
}

export async function POST(request: Request) {
  let body: unknown = {};
  try {
    body = await request.json();
  } catch {
    // Allow empty body to test server-side GEMINI_API_KEY
  }

  const parsed = ModelsRequestSchema.safeParse(body);
  const apiKey =
    (parsed.success ? parsed.data.apiKey?.trim() : "") ||
    process.env.GEMINI_API_KEY?.trim() ||
    "";

  if (!apiKey) {
    return Response.json(
      {
        ok: false,
        error:
          "Chưa có Gemini API Key. Hãy nhập API Key trong ô cấu hình (hoặc tắt công tắc AI để chạy chế độ Thuần Code).",
      },
      { status: 400 }
    );
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    const res = await fetch(
      `https://generativelanguage.googleapis.com/v1beta/models?key=${encodeURIComponent(apiKey)}`,
      { signal: controller.signal, cache: "no-store" }
    );
    clearTimeout(timer);

    const data = (await res.json()) as GoogleModelsResponse;
    if (!res.ok) {
      return Response.json(
        {
          ok: false,
          error: data.error?.message || `Xác thực Gemini API Key thất bại (HTTP ${res.status}).`,
        },
        { status: 401 }
      );
    }

    const models = (data.models ?? [])
      .filter((m) =>
        m.supportedGenerationMethods?.includes("generateContent") &&
        m.name?.includes("gemini")
      )
      .map((m) => ({
        id: (m.name ?? "").replace(/^models\//, ""),
        displayName: m.displayName ?? m.name ?? "",
      }))
      .slice(0, 25);

    return Response.json({
      ok: true,
      count: models.length,
      models,
      message: `Kết nối Gemini API thành công! Tìm thấy ${models.length} model khả dụng.`,
    });
  } catch (err) {
    return Response.json(
      {
        ok: false,
        error:
          err instanceof Error
            ? `Không thể kết nối tới Google Gemini API: ${err.message}`
            : "Lỗi mạng khi kiểm tra Gemini API Key.",
      },
      { status: 502 }
    );
  }
}
