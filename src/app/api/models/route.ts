import { GoogleGenAI } from "@google/genai";
import { z } from "zod";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const ModelsRequestSchema = z.object({
  apiKey: z.string().optional(),
  testModelId: z.string().optional(),
  allowNeonCascade: z.boolean().optional(),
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
      .filter(
        (m) =>
          m.supportedGenerationMethods?.includes("generateContent") &&
          m.name?.includes("gemini") &&
          !m.name?.includes("tts") &&
          !m.name?.includes("image") &&
          !m.name?.includes("embedding")
      )
      .map((m) => ({
        id: (m.name ?? "").replace(/^models\//, ""),
        displayName: m.displayName ?? m.name ?? "",
      }))
      .slice(0, 30);

    // Optional live 1-token generateContent ping so the user knows FOR SURE whether the chosen model has quota
    const requestedModel = parsed.success ? parsed.data.testModelId?.trim() : "";
    const allowCascade = parsed.success ? Boolean(parsed.data.allowNeonCascade) : false;

    if (requestedModel) {
      const ai = new GoogleGenAI({ apiKey });
      const candidates = allowCascade
        ? Array.from(new Set([requestedModel, "gemini-2.5-flash", "gemini-2.0-flash"]))
        : [requestedModel];

      let activePingModel = "";
      let lastPingError = "";

      for (const candidate of candidates) {
        try {
          await ai.models.generateContent({
            model: candidate,
            contents: "Trả lời ngắn gọn: OK",
            config: { maxOutputTokens: 16, temperature: 0 },
          });
          activePingModel = candidate;
          break;
        } catch (pingErr) {
          lastPingError = pingErr instanceof Error ? pingErr.message : String(pingErr);
        }
      }

      if (!activePingModel) {
        const isQuota = /\b429\b|RESOURCE_EXHAUSTED|quota/i.test(lastPingError);
        return Response.json(
          {
            ok: false,
            models,
            error: isQuota
              ? `API Key hợp lệ (${models.length} model), NHƯNG model "${requestedModel}" đã hết Quota (HTTP 429). Hãy chọn "Gemini 2.5 Flash" hoặc model khác bên phải!`
              : `API Key hợp lệ nhưng không gọi được model "${requestedModel}": ${lastPingError.slice(0, 180)}`,
          },
          { status: 429 }
        );
      }

      const cascadedNote =
        activePingModel !== requestedModel
          ? ` (${requestedModel} hết quota Free Tier → đã tự động chuyển sang ${activePingModel})`
          : "";

      return Response.json({
        ok: true,
        count: models.length,
        models,
        verifiedModel: activePingModel,
        message: `Gọi thử AI thật thành công trên "${activePingModel}"${cascadedNote}! (${models.length} model khả dụng)`,
      });
    }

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
