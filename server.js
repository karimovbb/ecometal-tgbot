import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.dirname(fileURLToPath(import.meta.url));
if (fs.existsSync(path.join(ROOT, ".env"))) process.loadEnvFile(path.join(ROOT, ".env"));
const WEB_ROOT = path.join(ROOT, "web");
const DATA_ROOT = path.join(ROOT, "data");
const APPLICATIONS_ROOT = path.join(DATA_ROOT, "applications");
const PORT = Number(process.env.PORT || 3000);
const BOT_TOKEN = process.env.BOT_TOKEN || "";
const MANAGER_GROUP_ID = process.env.MANAGER_GROUP_ID || "";
const WEB_APP_URL = process.env.WEB_APP_URL || "";
const ADMIN_IDS = new Set((process.env.ADMIN_IDS || "").split(",").map((item) => item.trim()).filter(Boolean));
const ALLOW_DEV_AUTH = process.env.ALLOW_DEV_AUTH === "true";
const PRICE_FILE = path.join(DATA_ROOT, "prices.json");
const requestsByIp = new Map();
const MAX_BODY = 27 * 1024 * 1024;
const MAX_PHOTO = 5 * 1024 * 1024;

fs.mkdirSync(APPLICATIONS_ROOT, { recursive: true });

const METAL_LABELS = {
  black_metal: { ru: "Чёрный металл", uz: "Qora metall" },
  cast_iron: { ru: "Чугун", uz: "Cho‘yan" },
  copper: { ru: "Медь", uz: "Mis" },
  brass: { ru: "Латунь", uz: "Latun" },
  aluminium: { ru: "Алюминий", uz: "Alyuminiy" },
  stainless: { ru: "Нержавейка", uz: "Zanglamaydigan po‘lat" },
  cable: { ru: "Кабель", uz: "Kabel" },
  tin: { ru: "Жесть / банки", uz: "Tunuka / bankalar" },
  radiator: { ru: "Радиатор", uz: "Radiator" },
  other: { ru: "Другое", uz: "Boshqa" }
};

const TEXT = {
  ru: {
    received: "✅ Заявка #{id} принята. Менеджер свяжется с вами по телефону.",
    status: { new: "Новая", working: "В работе", done: "Завершена", cancelled: "Отменена" },
    statusNotice: "Статус заявки #{id}: {status}.",
    prices: "Ориентировочный прайс, UZS/кг:\n{items}\n\nИтоговая цена зависит от качества, засора и объёма.",
    unauthorized: "Команда доступна только администраторам.",
    noToken: "BOT_TOKEN не настроен. Заполните .env и перезапустите сервер."
  },
  uz: {
    received: "✅ #{id}-arizangiz qabul qilindi. Menejer telefon orqali bog‘lanadi.",
    status: { new: "Yangi", working: "Jarayonda", done: "Yakunlandi", cancelled: "Bekor qilindi" },
    statusNotice: "#{id} ariza holati: {status}.",
    prices: "Taxminiy prays, UZS/kg:\n{items}\n\nYakuniy narx sifat, aralashma va hajmga bog‘liq.",
    unauthorized: "Buyruq faqat administratorlar uchun.",
    noToken: "BOT_TOKEN sozlanmagan. .env faylini to‘ldirib, serverni qayta ishga tushiring."
  }
};

function loadPrices() {
  try { return JSON.parse(fs.readFileSync(PRICE_FILE, "utf8")); }
  catch { return {}; }
}

function savePrices(prices) {
  fs.writeFileSync(PRICE_FILE, JSON.stringify(prices, null, 2) + "\n", "utf8");
}

function normalizeLang(lang) { return lang === "uz" ? "uz" : "ru"; }
function formatMoney(value) { return new Intl.NumberFormat("ru-RU").format(Number(value || 0)); }
function escapeHtml(value = "") { return String(value).replace(/[&<>]/g, (char) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[char])); }
function metalLabel(key, lang = "ru") { return METAL_LABELS[key]?.[normalizeLang(lang)] || key; }

function priceText(lang = "ru") {
  return normalizeLang(lang) === "uz"
    ? "Metall rasmini, taxminiy vaznini va manzilingizni yuboring. Menejer joriy narxni alohida aytadi."
    : "Отправьте фото металла, примерный вес и адрес. Менеджер назовёт актуальную цену индивидуально.";
}

function parseMultipart(body, boundary) {
  const result = { fields: {}, files: [] };
  const marker = Buffer.from(`--${boundary}`);
  let cursor = 0;
  while (cursor < body.length) {
    const start = body.indexOf(marker, cursor);
    if (start < 0) break;
    const after = start + marker.length;
    if (body.slice(after, after + 2).toString() === "--") break;
    const headerStart = after + 2;
    const headerEnd = body.indexOf(Buffer.from("\r\n\r\n"), headerStart);
    if (headerEnd < 0) break;
    const headers = body.slice(headerStart, headerEnd).toString("utf8");
    const contentStart = headerEnd + 4;
    const next = body.indexOf(marker, contentStart);
    if (next < 0) break;
    const contentEnd = Math.max(contentStart, next - 2);
    const disposition = headers.match(/content-disposition:\s*form-data;\s*([^\r\n]+)/i)?.[1] || "";
    const name = disposition.match(/name="([^"]+)"/)?.[1];
    const filename = disposition.match(/filename="([^"]*)"/)?.[1];
    if (name) {
      const content = body.slice(contentStart, contentEnd);
      if (filename) result.files.push({ name, filename, content, contentType: headers.match(/content-type:\s*([^\r\n]+)/i)?.[1] || "application/octet-stream" });
      else result.fields[name] = content.toString("utf8");
    }
    cursor = next;
  }
  return result;
}

async function readBody(request) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > MAX_BODY) throw Object.assign(new Error("Request too large"), { statusCode: 413 });
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

function verifyInitData(initData) {
  if (ALLOW_DEV_AUTH && !initData) return { id: null, username: "dev" };
  if (!BOT_TOKEN || !initData) return null;
  const params = new URLSearchParams(initData);
  const receivedHash = params.get("hash");
  if (!receivedHash) return null;
  params.delete("hash");
  const dataCheckString = [...params.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([key, value]) => `${key}=${value}`).join("\n");
  const secretKey = crypto.createHmac("sha256", "WebAppData").update(BOT_TOKEN).digest();
  const calculatedHash = crypto.createHmac("sha256", secretKey).update(dataCheckString).digest("hex");
  if (receivedHash.length !== calculatedHash.length || !crypto.timingSafeEqual(Buffer.from(calculatedHash), Buffer.from(receivedHash))) return null;
  const authDate = Number(params.get("auth_date"));
  if (!Number.isSafeInteger(authDate) || Math.abs(Date.now() / 1000 - authDate) > 86400) return null;
  try { const user = JSON.parse(params.get("user") || "{}"); return Number.isSafeInteger(user.id) && user.id > 0 ? user : null; } catch { return null; }
}

async function telegram(method, payload = {}) {
  if (!BOT_TOKEN) throw new Error("BOT_TOKEN is missing");
  const response = await fetch(`https://api.telegram.org/bot${BOT_TOKEN}/${method}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(payload) });
  const data = await response.json();
  if (!data.ok) throw new Error(data.description || `Telegram ${method} failed`);
  return data.result;
}

async function telegramMultipart(method, fields, file) {
  const form = new FormData();
  for (const [key, value] of Object.entries(fields)) form.append(key, typeof value === "string" ? value : JSON.stringify(value));
  form.append(file.field, new Blob([file.content], { type: file.contentType }), file.filename || "photo.jpg");
  const response = await fetch(`https://api.telegram.org/bot${BOT_TOKEN}/${method}`, { method: "POST", body: form });
  const data = await response.json();
  if (!data.ok) throw new Error(data.description || `Telegram ${method} failed`);
  return data.result;
}

function applicationMessage(app) {
  return [
    `🟠 <b>Новая заявка #${escapeHtml(app.id)}</b>`,
    `👤 ${escapeHtml(app.name)}`,
    `📞 <a href="tel:${escapeHtml(app.phone)}">${escapeHtml(app.phone)}</a>`,
    `📍 ${escapeHtml(app.address)}`,
    `♻️ ${escapeHtml(metalLabel(app.metalType, "ru"))}`,
    `⚖️ ${escapeHtml(app.weight)} кг`,
    app.date || app.time ? `📅 ${escapeHtml(app.date)} ${escapeHtml(app.time)}` : "",
    app.comment ? `💬 ${escapeHtml(app.comment)}` : "",
    `🌐 ${app.lang === "uz" ? "UZ" : "RU"}`
  ].filter(Boolean).join("\n");
}

function statusKeyboard(id, current = "new") {
  const buttons = [["new", "working"], ["done", "cancelled"]];
  return { inline_keyboard: buttons.map((row) => row.map((status) => ({ text: `${status === current ? "✅ " : ""}${TEXT.ru.status[status]}`, callback_data: `status|${id}|${status}` }))) };
}

async function notifyManagers(app, files) {
  if (!MANAGER_GROUP_ID) throw new Error("MANAGER_GROUP_ID is missing");
  const replyMarkup = statusKeyboard(app.id);
  if (files.length) {
    await telegramMultipart("sendPhoto", { chat_id: MANAGER_GROUP_ID, caption: applicationMessage(app), parse_mode: "HTML", reply_markup: replyMarkup }, { ...files[0], field: "photo" });
    for (const file of files.slice(1)) try {
      await telegramMultipart("sendPhoto", { chat_id: MANAGER_GROUP_ID, caption: `Фото к заявке #${app.id}` }, { ...file, field: "photo" });
    } catch (error) { console.error("Additional photo delivery:", app.id, error); }
  } else await telegram("sendMessage", { chat_id: MANAGER_GROUP_ID, text: applicationMessage(app), parse_mode: "HTML", reply_markup: replyMarkup });
}

async function createApplication(parsed) {
  const { fields, files } = parsed;
  if (!BOT_TOKEN || !MANAGER_GROUP_ID) throw Object.assign(new Error("Bot is not configured"), { statusCode: 503 });
  const user = verifyInitData(fields.initData);
  if (!user) throw Object.assign(new Error("Telegram authorization failed"), { statusCode: 401 });
  const required = ["name", "phone", "address", "metalType", "weight"];
  const missing = required.filter((key) => !fields[key]);
  if (missing.length) throw Object.assign(new Error(`Missing fields: ${missing.join(", ")}`), { statusCode: 400 });
  if (!Object.hasOwn(METAL_LABELS, fields.metalType) || !/^\+998\d{9}$/.test(fields.phone.replace(/[\s()-]/g, "")) ||
      !Number.isFinite(Number(fields.weight)) || Number(fields.weight) <= 0 ||
      fields.name.length > 80 || fields.address.length > 300 || (fields.comment || "").length > 1000)
    throw Object.assign(new Error("Invalid application fields"), { statusCode: 400 });
  if (files.length < 1 || files.length > 5) throw Object.assign(new Error("Choose 1 to 5 photos"), { statusCode: 400 });
  for (const file of files) {
    const signature = file.contentType === "image/jpeg" ? file.content.subarray(0, 3).equals(Buffer.from([0xff, 0xd8, 0xff]))
      : file.contentType === "image/png" ? file.content.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]))
      : file.contentType === "image/webp" ? file.content.subarray(0, 4).toString() === "RIFF" && file.content.subarray(8, 12).toString() === "WEBP"
      : false;
    if (file.name !== "photos" || file.content.length > MAX_PHOTO || !signature)
      throw Object.assign(new Error("Unsupported or oversized photo"), { statusCode: 400 });
  }
  const id = `${Date.now().toString(36).toUpperCase()}${crypto.randomBytes(2).toString("hex").toUpperCase()}`;
  const app = { id, ...Object.fromEntries(required.map((key) => [key, fields[key]])), date: fields.date || "", time: fields.time || "", comment: fields.comment || "", lang: normalizeLang(fields.lang), telegramUserId: user.id || null, username: user.username || "", status: "new", createdAt: new Date().toISOString(), photoCount: files.length };
  const appFile = path.join(APPLICATIONS_ROOT, `${id}.json`);
  fs.writeFileSync(appFile, JSON.stringify(app, null, 2), "utf8");
  await notifyManagers(app, files);
  app.status = "delivered";
  fs.writeFileSync(appFile, JSON.stringify(app, null, 2), "utf8");
  if (app.telegramUserId) try {
    await telegram("sendMessage", { chat_id: app.telegramUserId, text: TEXT[app.lang].received.replace("{id}", app.id) });
  } catch (error) { console.error("Client notification:", error); }
  return app;
}

async function handleApplication(request, response) {
  const contentType = request.headers["content-type"] || "";
  const boundary = contentType.match(/^multipart\/form-data;.*boundary="?([^";]+)"?/i)?.[1];
  if (!boundary) return sendJson(response, 400, { error: "multipart/form-data is required" });
  try {
    const parsed = parseMultipart(await readBody(request), boundary);
    const app = await createApplication(parsed);
    sendJson(response, 201, { ok: true, id: app.id });
  } catch (error) {
    console.error(error);
    sendJson(response, error.statusCode || 500, { error: error.message || "Internal server error" });
  }
}

function sendJson(response, status, payload) { response.writeHead(status, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }); response.end(JSON.stringify(payload)); }
function contentType(file) { return { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".svg": "image/svg+xml" }[path.extname(file).toLowerCase()] || "application/octet-stream"; }

async function handleBotUpdate(update) {
  if (update.callback_query) {
    const query = update.callback_query;
    const [action, id, status] = String(query.data || "").split("|");
    if (action !== "status") return;
    if (!ADMIN_IDS.has(String(query.from.id))) return telegram("answerCallbackQuery", { callback_query_id: query.id, text: "Только для менеджеров", show_alert: true });
    if (!Object.hasOwn(TEXT.ru.status, status) || !/^[A-Z0-9]{8,24}$/.test(id)) return telegram("answerCallbackQuery", { callback_query_id: query.id, text: "Неверная команда", show_alert: true });
    const file = path.join(APPLICATIONS_ROOT, `${id}.json`);
    if (!fs.existsSync(file)) return telegram("answerCallbackQuery", { callback_query_id: query.id, text: "Заявка не найдена", show_alert: true });
    const app = JSON.parse(fs.readFileSync(file, "utf8"));
    app.status = status; app.updatedAt = new Date().toISOString();
    fs.writeFileSync(file, JSON.stringify(app, null, 2), "utf8");
    await telegram("answerCallbackQuery", { callback_query_id: query.id, text: `Статус: ${TEXT.ru.status[status]}` });
    if (query.message) await telegram("editMessageReplyMarkup", { chat_id: query.message.chat.id, message_id: query.message.message_id, reply_markup: statusKeyboard(id, status) });
    if (app.telegramUserId) await telegram("sendMessage", { chat_id: app.telegramUserId, text: TEXT[app.lang].statusNotice.replace("{id}", app.id).replace("{status}", TEXT[app.lang].status[status]) });
    return;
  }
  const message = update.message;
  if (!message?.text) return;
  const [command, ...args] = message.text.trim().split(/\s+/);
  const lang = normalizeLang(message.from?.language_code?.startsWith("uz") ? "uz" : "ru");
  if (command === "/id") return telegram("sendMessage", { chat_id: message.chat.id, text: `chat_id: ${message.chat.id}` });
  if (command === "/start") {
    const markup = WEB_APP_URL ? { inline_keyboard: [[{ text: lang === "uz" ? "Ariza qoldirish" : "Оставить заявку", web_app: { url: WEB_APP_URL } }]] } : undefined;
    return telegram("sendMessage", { chat_id: message.chat.id, text: lang === "uz" ? "EcoMetal.uz botiga xush kelibsiz. Ariza qoldirish uchun tugmani bosing." : "Добро пожаловать в EcoMetal.uz. Нажмите кнопку, чтобы оставить заявку.", reply_markup: markup });
  }
  if (command === "/prices") return telegram("sendMessage", { chat_id: message.chat.id, text: priceText(lang) });
  if (command === "/setmenu") {
    if (!ADMIN_IDS.has(String(message.from.id))) return telegram("sendMessage", { chat_id: message.chat.id, text: TEXT[lang].unauthorized });
    if (!WEB_APP_URL) return telegram("sendMessage", { chat_id: message.chat.id, text: "WEB_APP_URL не настроен." });
    await telegram("setChatMenuButton", { chat_id: message.chat.id, menu_button: { type: "web_app", text: "EcoMetal", web_app: { url: WEB_APP_URL } } });
    return telegram("sendMessage", { chat_id: message.chat.id, text: "Кнопка Mini App установлена." });
  }
  if (command === "/setprice") {
    if (!ADMIN_IDS.has(String(message.from.id))) return telegram("sendMessage", { chat_id: message.chat.id, text: TEXT[lang].unauthorized });
    const [key, value] = args; const prices = loadPrices();
    if (!METAL_LABELS[key] || !Number.isFinite(Number(value))) return telegram("sendMessage", { chat_id: message.chat.id, text: `Формат: /setprice copper 110000\nКлючи: ${Object.keys(METAL_LABELS).join(", ")}` });
    prices[key] = Math.max(0, Math.round(Number(value))); savePrices(prices);
    return telegram("sendMessage", { chat_id: message.chat.id, text: `Цена обновлена: ${metalLabel(key)} — ${formatMoney(prices[key])} UZS/кг` });
  }
}

async function poll() {
  if (!BOT_TOKEN) return console.warn("BOT_TOKEN is empty: web server is running, Telegram polling is disabled.");
  let offset = 0;
  while (true) {
    try {
      const updates = await telegram("getUpdates", { offset, timeout: 25, allowed_updates: ["message", "callback_query"] });
      for (const update of updates) { await handleBotUpdate(update); offset = update.update_id + 1; }
    } catch (error) { console.error("Telegram polling:", error.message); await new Promise((resolve) => setTimeout(resolve, 3000)); }
  }
}

const server = http.createServer(async (request, response) => {
  const url = new URL(request.url, `http://${request.headers.host || "localhost"}`);
  if (request.method === "OPTIONS") { response.writeHead(204); return response.end(); }
  if (url.pathname === "/api/prices" && request.method === "GET") return sendJson(response, 200, { labels: METAL_LABELS, currency: "UZS" });
  if (url.pathname === "/api/applications" && request.method === "POST") {
    const ip = request.socket.remoteAddress || "unknown";
    const now = Date.now();
    const recent = (requestsByIp.get(ip) || []).filter((time) => now - time < 60000);
    if (recent.length >= 10) return sendJson(response, 429, { error: "Too many requests" });
    recent.push(now); requestsByIp.set(ip, recent);
    if (requestsByIp.size > 10000) requestsByIp.clear();
    return handleApplication(request, response);
  }
  let file = url.pathname === "/" ? "index.html" : url.pathname.replace(/^\/+/, "");
  file = path.normalize(path.join(WEB_ROOT, file));
  if (path.relative(WEB_ROOT, file).startsWith("..") || !fs.existsSync(file) || fs.statSync(file).isDirectory()) return sendJson(response, 404, { error: "Not found" });
  response.writeHead(200, { "content-type": contentType(file), "cache-control": "no-cache" });
  fs.createReadStream(file).pipe(response);
});

server.listen(PORT, () => { console.log(`EcoMetal Mini App: http://localhost:${PORT}`); if (BOT_TOKEN && MANAGER_GROUP_ID) poll(); else console.log("Set BOT_TOKEN and MANAGER_GROUP_ID to enable bot notifications."); });
