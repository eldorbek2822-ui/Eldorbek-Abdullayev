# Muxtasham ERP — Kod auditi va tuzatishlar

**Sana:** 2026-07-17
**Ko'lam:** Server yadro (auth, savdo, kassa, public), klient kritik oqimlar (kassa, AI chiqishlari), sxema va hujjatlar.
**Eslatma:** MCP ulanish faqat o'qish rejimida bo'lgani uchun tuzatishlar to'g'ridan-to'g'ri kiritilmadi — har bir topilma uchun **tayyor kod** quyida berilgan. Replit'da shu hujjatdagi patch'larni ketma-ket qo'llash kifoya.

---

## Umumiy baho

Kod sifati **juda yuqori**: tranzaksiyalar, `SELECT ... FOR UPDATE` qulflari, tartiblangan qulflash (deadlock'dan himoya), idempotency kalitlari, qatlamli rate-limit, XSS'dan to'g'ri himoya (avval escape, keyin markdown), MCP deny-list, rasm yuklashda 3 qatlamli himoya, 30+ test fayli va yopilgan threat-model topilmalari. Quyidagilar — shu darajadagi kodda qolgan **haqiqiy** kamchiliklar.

---

## 1-topilma (MUHIM): Savdo rate-limiter aslida xodim bo'yicha emas, IP bo'yicha ishlaydi

**Fayl:** `server/index.ts` (salesLimiter)

**Muammo:** Kommentda "bir xodim 1 daqiqada 30 tadan ortiq savdo qila olmaydi" deyilgan, lekin:

```ts
keyGenerator: (req, res) => (req as any).auth?.workerId || ipKeyGenerator(req.ip ?? "unknown"),
```

`req.auth` faqat `requireAuth` middleware'dan KEYIN paydo bo'ladi, limiter esa undan OLDIN ishlaydi — demak `req.auth` bu yerda **doim `undefined`** va limit amalda **IP bo'yicha** hisoblanadi. Oqibatlar:

1. Bitta do'konda bitta Wi-Fi/NAT ortida ishlaydigan **bir nechta sotuvchi umumiy 30/daqiqa limitni bo'lishadi** — band paytda halol savdolar 429 bilan bloklanadi.
2. `app.use("/api/sales", ...)` **GET so'rovlarni ham** sanaydi — savdo tarixi sahifasining oddiy yangilanishlari limitni yeb qo'yadi.

Yonidagi `apiLimiter` buni to'g'ri qiladi (`getAuthFromRequest` bilan JWT'ni bevosita o'qiydi) — xuddi shu usulni qo'llash kerak.

**Tuzatish** (`server/index.ts`):

```ts
const salesLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  // Faqat savdo YARATISH cheklanadi — GET (tarix/ro'yxat) hisobga olinmaydi.
  skip: (req) => req.method !== "POST",
  // req.auth bu bosqichda hali yo'q — JWT'ni to'g'ridan-to'g'ri o'qiymiz (apiLimiter bilan bir xil usul).
  keyGenerator: (req) => getAuthFromRequest(req)?.workerId ?? ipKeyGenerator(req.ip ?? "unknown"),
  message: { error: "Juda ko'p savdo, sekinroq" },
});
```

---

## 2-topilma (MUHIM): Production'da JWT_SECRET bo'lmasa server jimgina tasodifiy kalit yaratadi

**Fayl:** `server/env.ts`

**Muammo:**

```ts
JWT_SECRET: z.string().min(32).default(() => {
  const generated = crypto.randomBytes(64).toString("hex");
  console.log("[Env] JWT_SECRET topilmadi, vaqtinchalik kalit yaratildi...");
  return generated;
}),
```

Bu dev uchun qulay, lekin production'da xavfli:

1. **Har restart/redeploy'da hamma xodim sessiyasi bekor bo'ladi** — va sabab log'dagi bitta satrdan boshqa hech qayerda ko'rinmaydi.
2. Deployment **bir nechta instansga scale bo'lsa** (Replit autoscale), har instans O'ZINING kalitini yaratadi — bitta instans imzolagan token boshqasida 401 beradi, natijada "tasodifiy chiqib ketish" degan tushunarsiz xatolar boshlanadi.
3. `INTEGRATION.md` va threat model "production'da JWT_SECRET majburiy" deb hisoblaydi — kod buni majburlamaydi, sozlash xatosi sezilmay qoladi.

**Tuzatish** (`server/env.ts`):

```ts
const envSchema = z
  .object({
    DATABASE_URL: z.string().min(1, "DATABASE_URL majburiy"),
    APP_DATABASE_URL: z.string().optional(),
    JWT_SECRET: z.string().min(32).optional(),
    PORT: z.string().default("5000"),
    NODE_ENV: z.enum(["development", "production"]).default("development"),
    AI_INTEGRATIONS_OPENAI_API_KEY: z.string().optional(),
    AI_INTEGRATIONS_OPENAI_BASE_URL: z.string().optional(),
    SENTRY_DSN: z.string().optional(),
  })
  .superRefine((v, ctx) => {
    if (v.NODE_ENV === "production" && !v.JWT_SECRET) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["JWT_SECRET"],
        message: "Production'da JWT_SECRET majburiy (kamida 32 belgi). Secrets'ga qo'shing.",
      });
    }
  });

function validateEnv() {
  const result = envSchema.safeParse(process.env);
  if (!result.success) {
    console.error("Muhit o'zgaruvchilari xatosi:");
    for (const issue of result.error.issues) {
      console.error(`  ${issue.path.join(".")}: ${issue.message}`);
    }
    process.exit(1);
  }
  const data = result.data;
  if (!data.JWT_SECRET) {
    // Faqat development: vaqtinchalik kalit (restart'da o'zgaradi).
    data.JWT_SECRET = crypto.randomBytes(64).toString("hex");
    console.log("[Env] JWT_SECRET topilmadi — DEV uchun vaqtinchalik kalit yaratildi");
  }
  return data as typeof data & { JWT_SECRET: string };
}
```

---

## 3-topilma (O'RTA): Kassa "Qo'lda kirim/chiqim" va xarajatlarda idempotency himoyasi yo'q

**Fayllar:** `shared/schema/finance.ts`, `server/routes/cash.ts` (`POST /api/cash/movements`), `client/src/pages/kassa-v2.tsx` (`ManualModal`), `server/routes/expenses.ts`

**Muammo:** Transfer, inkassatsiya va ayirboshlash puxta `dedupe_key` bilan himoyalangan, lekin:

- `POST /api/cash/movements` (qo'lda kirim/chiqim) `postMovement`ni **dedupeKey'siz** chaqiradi;
- `cashManualMovementPayloadSchema`da `idempotencyKey` maydoni yo'q;
- xarajat yaratish (`POST /api/expenses`) ham idempotency'siz.

Tarmoq uzilib qolganda ("so'rov ketdi, javob kelmadi") klient qayta urinsa — **bitta kirim/xarajat ikki marta yoziladi** va kassa/P&L noto'g'ri bo'ladi. Klientdagi `loading` tugma-bloki faqat ikki bosishdan himoya qiladi, retry'dan emas.

**Tuzatish (server):**

`shared/schema/finance.ts` — manual movement sxemasiga qo'shing (transfer/collect/exchange'dagi bilan bir xil):

```ts
idempotencyKey: z.string().trim().min(8).max(80).optional(),
```

`server/routes/cash.ts` — `POST /api/cash/movements` ichida `postMovement` chaqiruviga:

```ts
const row = await postMovement(db, {
  // ... mavjud maydonlar o'zgarishsiz ...
  dedupeKey: v.idempotencyKey ? `manual:${v.idempotencyKey}` : null,
});
// Takroriy so'rovda postMovement null qaytaradi (onConflictDoNothing) — buni
// xato emas, muvaffaqiyat deb qaytaring:
if (!row) {
  if (v.idempotencyKey) return res.status(200).json({ ok: true, deduped: true });
  return res.status(400).json({ error: "Pul harakatini yozib bo'lmadi" });
}
```

**Tuzatish (klient)** — `kassa-v2.tsx` `ManualModal` ichiga (boshqa modallar bilan bir xil naqsh):

```ts
const idempotencyKey = useMemo(() => `mn-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`, []);
// va api.cash.addMovement({ ..., idempotencyKey }) hamda api.ts'dagi tipga maydon qo'shish
```

Xuddi shu naqshni `POST /api/expenses` uchun ham qo'llash tavsiya etiladi (expenses jadvaliga `idempotency_key` unique-nullable ustun + `onConflictDoNothing`).

---

## 4-topilma (PAST): Kassa modallarida idempotency kaliti summa o'zgarganda ham eski qolaveradi

**Fayl:** `client/src/pages/kassa-v2.tsx` (ExchangeModal, TransferModal, CollectModal)

**Muammo:** Kalit modal ochilganda **bir marta** yaratiladi (`useMemo(..., [])`). Kam uchraydigan, lekin haqiqiy stsenariy: so'rov serverda **muvaffaqiyatli o'tdi, lekin javob yo'qoldi** → foydalanuvchi xatoni ko'rdi → summani **o'zgartirib** qayta yubordi → server eski juftlikni ko'rib `ok` qaytaradi, **yangi summa esa amalga oshmaydi** — foydalanuvchi "Ayirboshlandi" xabarini ko'radi, lekin boshqa summa uchun.

**Tuzatish:** kalit tarkibiga payload'ni qo'shing — bir xil payload retry'i dedupe bo'ladi, o'zgargan payload yangi kalit oladi:

```ts
const [nonce] = useState(() => `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`);
// ExchangeModal misolida:
const idempotencyKey = useMemo(
  () => `ex-${nonce}-${direction}-${method}-${amount}-${rate}`.slice(0, 80),
  [nonce, direction, method, amount, rate],
);
```

(TransferModal: `tx-${nonce}-${fromLocation}-${fromMethod}-${toLocation}-${toMethod}-${amount}`; CollectModal: `col-${nonce}-${target.location}-${target.method}-${amount}`.)

---

## 5-topilma (PAST): Rulon QR kodlari `Math.random` bilan, kolliziya tekshiruvisiz

**Fayl:** `server/qr-service.ts`

**Muammo:** `MX-` + 8 belgi base36, `Math.random` — kriptografik emas va takrorlanish ehtimoli (kichik bo'lsa ham) bor. QR kod rulonning jismoniy identifikatori — ikkita rulonga bir xil kod tushsa, skanerlashda noto'g'ri rulon ochiladi va buni sezish qiyin.

**Tuzatish:**

```ts
import crypto from "crypto";

export function generateQRCode(): string {
  // 5 bayt = 2^40 variant, kriptografik tasodifiy. Format: MX-XXXXXXXXXX (10 hex belgi).
  return `MX-${crypto.randomBytes(5).toString("hex").toUpperCase()}`;
}
```

Qo'shimcha mustahkamlik uchun `product_rolls.qr_code`ga unique indeks qo'shing (mavjud bo'lmasa) — kolliziya baza darajasida ushlanadi:

```sql
CREATE UNIQUE INDEX IF NOT EXISTS idx_product_rolls_qr_code ON product_rolls (qr_code);
```

---

## 6-topilma (PAST): `loginAttempts` xaritasi hech qachon tozalanmaydi

**Fayl:** `server/auth.ts`

**Muammo:** Muvaffaqiyatli kirishda `delete` bor, lekin muvaffaqiyatsiz urinishlar yozuvlari abadiy qoladi — uzoq ishlagan serverda xotira asta o'sadi.

**Tuzatish** (fayl oxiriga):

```ts
// Eski urinish yozuvlarini soatiga bir tozalash — xotira o'smasligi uchun.
setInterval(() => {
  const now = Date.now();
  for (const [ip, a] of loginAttempts) {
    if (a.lockedUntil < now) loginAttempts.delete(ip);
  }
}, 60 * 60 * 1000).unref();
```

---

## 7-topilma (PAST): `listMovements` noto'g'ri sana kelsa 500 qaytaradi

**Fayl:** `server/cash-service.ts`

**Muammo:** `new Date(f.from)` noto'g'ri satrda `Invalid Date` bo'ladi va SQL parametr sifatida Postgres xatosiga (500) olib keladi. `limit/offset` to'g'ri clamp qilingan, sanalar esa yo'q.

**Tuzatish:**

```ts
const parseDate = (s?: string): Date | undefined => {
  if (!s) return undefined;
  const d = new Date(s);
  return isNaN(d.getTime()) ? undefined : d;
};
const fromD = parseDate(f.from);
const toD = parseDate(f.to);
if (fromD) conds.push(sql`m.created_at >= ${fromD}`);
if (toD) conds.push(sql`m.created_at <= ${toD}`);
```

(`getMoneySummary`dagi `from/to` uchun ham xuddi shu tekshiruv.)

---

## 8-topilma (PAST): API javob tanasi log'ga yoziladi

**Fayl:** `server/index.ts` (logging middleware)

**Muammo:** Har `/api` javobning birinchi 200 belgisi konsol log'iga yoziladi. Login va passkey chiqarib tashlangan, lekin qolgan endpointlar (mijoz balanslari, qarzlar, moliya) log'da ochiq qoladi — Replit log'lari saqlanadigan/ko'rinadigan muhitda bu keraksiz ma'lumot sizib chiqishi.

**Tavsiya:** production'da tanani umuman yozmaslik:

```ts
if (capturedJsonResponse && env.NODE_ENV !== "production" &&
    path !== "/api/workers/auth" && path !== "/api/passkeys/login/finish") {
  // ...mavjud logika...
}
```

---

## 9-topilma (PAST): Public mahsulot JSON'ida `photoDataUrl` har doim qaytadi

**Fayl:** `server/routes/public.ts` (`GET /api/public/product/:id`)

**Muammo:** `photoUrl` mavjud bo'lsa ham base64 `photoDataUrl` (yuzlab KB bo'lishi mumkin) javobga qo'shiladi — anonim, 60/min limitli endpoint uchun keraksiz trafik.

**Tuzatish:**

```ts
photoUrl: product.photoUrl,
photoDataUrl: product.photoUrl ? null : product.photoDataUrl,
```

---

## 10. Hujjat nomuvofiqliklari (kod to'g'ri, hujjat eskirgan)

| Hujjat | Yozilgan | Aslida (kod) |
|---|---|---|
| `INTEGRATION.md` §4, §10 | `GET /api/public/products/:id` | `GET /api/public/product/:id` (birlik) |
| `INTEGRATION.md` §10 | "Narx... chiqmaydi" | Public sahifa va JSON **narxni qaytaradi** (ataylab, buyurtma uchun) |
| `INTEGRATION.md` §4.1 | `Idempotency-Key` **header** | Server kalitni **body**dagi `idempotencyKey` maydonidan oladi |
| `Muxtasham_Tavsif.txt` §2 | "JWT 24 soat", "4 raqamli PIN", "5 daqiqa blok" | 8 soat (`JWT_EXPIRY="8h"`), PIN kamida 6 belgi, blok 15 daqiqa |

---

## 11. Alohida ta'kidlash kerak bo'lgan kuchli tomonlar

- **Savdo oqimi:** advisory lock + unique `idempotency_key` + `FOR UPDATE` + tartiblangan qulflash — dublikat savdo va overselling amalda yopilgan.
- **Kassa:** atomik juftliklar (`out`+`in`), `dedupe_key`, TX ichida `FOR UPDATE` balans tekshiruvi (TOCTOU yo'q), UZS/USD qat'iy ajratilgan.
- **XSS:** AI chiqishlari (`voice-assistant-fab`, `weekly-report`) va SSR sahifa (`/m/:id`) — hamma joyda avval escape, keyin formatlash; JSON-LD `escJson` bilan.
- **Xavfsizlik jarayoni:** threat_model.md dagi barcha avvalgi topilmalar haqiqatan yopilgan (kodda tekshirildi: finance director-only, MCP `.sql` deny, rasm yuklash 3 qatlam, `sql.raw` yo'q qilingan).
- **Ishga tushirish:** `ensure*` idempotent DDL'lar `listen()`dan keyin fonda — cold-start downtime yo'q.

---

## Tavsiya etilgan qo'llash tartibi

1. **1- va 2-topilmalar** — darhol (5 daqiqalik o'zgarishlar, ta'siri katta).
2. **3- va 12-topilmalar** — keyingi ish sessiyasida (sxema + route + klient, ~30 daqiqa).
3. **4–9, 13** — navbatdagi tozalash pass'ida.
4. **10** — hujjatlarni yangilash (INTEGRATION.md tashqi integratorlar uchun manba, noto'g'ri endpoint nomi ularni adashtiradi).

---

# Ikkinchi bosqich — qo'shimcha modullar (xodimlar, oylik, rasxod, MCP OAuth, Telegram)

Auditning ikkinchi bo'limi: `server/routes/workers.ts`, `server/salary-service.ts`, `server/routes/salary.ts`, `server/routes/expenses.ts`, `server/mcp-oauth.ts`, `server/mcp-server.ts`, `server/routes/telegram-intake.ts`, `server/routes.ts` (auth middleware + seed). Bu modullar ham yuqori sifatli — quyida qolgan haqiqiy topilmalar.

---

## 12-topilma (MUHIM): OAuth "Ruxsat berish" PIN formasi asosiy login bloklashidan chetda — ikkinchi, kuchsizroq brute-force yuzasi

**Fayl:** `server/mcp-oauth.ts` (`authorizePost` + `authorizePostLimiter`)

**Muammo:** `POST /oauth/authorize` direktorning login + PIN'ini tekshiradi (Claude AI ulanishini tasdiqlash uchun). Lekin bu yo'l:

- faqat `authorizePostLimiter` bilan himoyalangan: **20 muvaffaqiyatsiz urinish/daqiqa/IP** (`skipSuccessfulRequests: true`);
- `server/auth.ts`dagi asosiy login bloklashiga (`loginAttempts` — **5 urinish / 15 daqiqa**, so'ng 15 daqiqa blok) **umuman ulanmagan**.

Natijada direktor PIN'ini `/api/workers/auth` orqali sekin (5/15daq) emas, `/oauth/authorize` orqali **ancha tez** — 20/daqiqa ≈ 1200/soat tanlash mumkin. PIN 6 raqamli (10⁶) bo'lgani uchun bu asosiy login himoyasini aylanib o'tadigan zaif nuqta. Direktor login nomlari esa oldindan taxmin qilinadi (`admin`, seed'dagi ismlar).

**Tuzatish:** OAuth PIN tekshiruvini ham asosiy `loginAttempts` mexanizmiga ulang — bitta umumiy hisoblagich ikkala yuzani ham qamrab olsin. `auth.ts`da yordamchi eksport qiling:

```ts
// auth.ts
export function checkLoginLock(ip: string): number {
  const a = loginAttempts.get(ip);
  if (a && a.lockedUntil > Date.now()) return Math.ceil((a.lockedUntil - Date.now()) / 1000);
  return 0;
}
export function recordLoginFailure(ip: string): void {
  const curr = loginAttempts.get(ip) || { count: 0, lockedUntil: 0 };
  curr.count++;
  if (curr.count >= MAX_LOGIN_ATTEMPTS) { curr.lockedUntil = Date.now() + LOCK_DURATION; curr.count = 0; }
  loginAttempts.set(ip, curr);
}
export function clearLoginAttempts(ip: string): void { loginAttempts.delete(ip); }
```

`mcp-oauth.ts` `authorizePost` boshida:

```ts
const ip = (req.ip || req.socket?.remoteAddress || "unknown").toString();
const waitSec = checkLoginLock(ip);
if (waitSec > 0) {
  return res.status(429).type("html").send(renderAuthorizePage({
    params, clientName: v.clientName, error: `Juda ko'p urinish. ${waitSec} soniya kuting.`,
  }));
}
```

va PIN xato bo'lganda `recordLoginFailure(ip)`, muvaffaqiyatda `clearLoginAttempts(ip)`. Shunda ikkala yo'l bitta qat'iy limitni bo'lishadi.

---

## 13-topilma (O'RTA, 3-topilmaning davomi): Rasxod yaratishda idempotency yo'q — oylik esa to'g'ri himoyalangan

**Fayl:** `server/routes/expenses.ts` (`POST /api/expenses`)

**Muammo va taqqoslash:** Bu ikki pul-yozuvi oqimining farqi diqqatga sazovor:

- **Oylik** (`POST /api/salary/payments`) — `uniq_salary_worker_period` unique cheklovi bilan himoyalangan; qayta urinish `23505` beradi va kod uni `409` ("allaqachon mavjud") deb ushlaydi. **Dublikat bo'lmaydi.** ✅
- **Rasxod** (`POST /api/expenses`) — har chaqiruvda yangi `row.id` yaratiladi, `dedupeKey: expense:${row.id}` esa shu yangi id'ga bog'langan. Demak tarmoq qayta urinsa **ikkita rasxod + ikkita kassa 'out'** yoziladi. ❌

Bu 3-topilmaning aniq isboti (kassa qo'lda kirim/chiqim ham xuddi shunday). Yechim — mijoz `Idempotency-Key` yuborsin va rasxodga nullable-unique `idempotency_key` ustuni qo'shilib `onConflictDoNothing` ishlatilsin, yoki kamida `POST /api/cash/movements` uchun 3-topilmadagi `dedupeKey` yechimi qo'llansin.

**Namuna (rasxod uchun):**

```sql
ALTER TABLE expenses ADD COLUMN IF NOT EXISTS idempotency_key text;
CREATE UNIQUE INDEX IF NOT EXISTS idx_expenses_idempotency_key
  ON expenses (idempotency_key) WHERE idempotency_key IS NOT NULL;
```

```ts
// createExpensePayloadSchema ga: idempotencyKey: z.string().trim().min(8).max(80).optional()
// insert values ga: idempotencyKey: v.idempotencyKey ?? null
// insert ga: .onConflictDoNothing({ target: schemaImport.expenses.idempotencyKey })
// natija bo'sh bo'lsa (takror) — mavjud rasxodni qaytaring, 200.
```

---

## 14. Ikkinchi bosqichda tasdiqlangan kuchli tomonlar

- **MCP OAuth 2.0** (`mcp-oauth.ts`) — namunali: PKCE **S256 majburiy** (plain rad etiladi), bir martalik kod (`DELETE ... RETURNING` atomik), `redirect_uri` **aniq** mos kelishi (timing-safe), `state` majburiy (CSRF), token har ishlatilganda worker'ning **faol + direktor** ekanini qayta tekshiradi, bekor qilish mavjud. Umumiy `MCP_TOKEN` faqat kod/fayl vositalarini ochadi; biznes ma'lumotlari (savdo/mijoz/qarz/moliya) faqat direktor OAuth tokeni orqali — to'g'ri ajratilgan (`mcp-server.ts` `businessTools`).
- **Rasxod/oylik bekor qilish** — kassa ledger qatorlari **hech qachon o'chirilmaydi**; teskari ("kompensatsion") harakat yoziladi, `dedupeKey` bilan idempotent, hammasi bitta tranzaksiyada — pul va yozuv hech qachon ajralmaydi.
- **Rasxod tahriri** — `FOR UPDATE` qulf + farqni DB'dagi joriy qiymatdan hisoblash → bir xil PATCH takrori diff=0 bo'lib no-op; tizim kategoriyalariga (`_kredit`/`_gap`/`_zakot`/`_salary`) qo'lda o'tkazish bloklangan; avtomatik (to'lovdan yaratilgan) rasxodni to'g'ridan-to'g'ri tahrirlash/o'chirish taqiqlangan.
- **Telegram intake webhook** — anonim, lekin `X-Telegram-Bot-Api-Secret-Token` timing-safe solishtiriladi; og'ir ish `setImmediate` bilan (Telegram timeout qilmaydi); token yo'q bo'lsa jimgina 200.
- **Xodim yaratish/tahrirlash** — faqat direktor; `workerId` hech qachon klientdan olinmaydi (rasxodda ham `auth.workerId`); PIN doim `hashPin` bilan xeshlanadi, javoblardan `stripPin` bilan olib tashlanadi.
- **Oylik hisobi** — ikki jarima tizimi (eski kunlik + smena) bir vaqtda qo'llanmaydi (`penaltyMode`), kech kelish ikki marta jarima qilinmaydi; bugungi/kelajak kunlari jarimaga kirmaydi.

---

# Uchinchi bosqich — yuk (landed-cost), inventar operatsiyalari

Auditning uchinchi bo'limi: `shared/landed-cost.ts`, `shared/wac.ts`, `server/routes/shipments.ts` (yuk yopish — eng murakkab moliyaviy yozuv), `server/routes/inventory-ops.ts` (qaytarish/ko'chirish/xarid).

---

## 15-topilma (O'RTA): Qaytarish / ko'chirish / xarid idempotency'siz — qisman qaytarishning tarmoq qayta urinishi ikki marta pul qaytaradi

**Fayl:** `server/routes/inventory-ops.ts` (`POST /api/returns`, `POST /api/transfers`, `POST /api/purchases`)

**Muammo:** Savdo (`/api/sales`) va kassa (transfer/collect/exchange) idempotency kaliti bilan himoyalangan, lekin bu uch endpoint har chaqiruvda **yangi `record.id` yaratadi**. Qaytarishdagi kassa harakati `dedupeKey: return:${record.id}:${method}` — yangi id'ga bog'langani uchun **hech qanday himoya bermaydi**.

**Aniq stsenariy (qaytarish):** sotuvchi 10 metrdan **3 metrni** qaytaradi, javob yo'qoladi, klient qayta yuboradi →

- ikkita `returns` yozuvi (jami 6m qaytarildi),
- ikki marta jismoniy restock (+6m omborga),
- ikki marta mijoz qarzi kamayadi (yoki ikki marta naqd kassadan chiqadi).

Kümülativ tekshiruvlar (`alreadyReturnedQty`, `refundUZS` vs `itemTotal`) faqat **to'liq** qaytarishni ushlaydi (6m > sotilgan 10m emas, shuning uchun o'tib ketadi). Ko'chirishda ikki marta stock siljiydi; xaridda ikki marta stock + WAC buziladi.

**Tuzatish:** uch jadvalning har biriga nullable-unique `idempotency_key` qo'shing, klient (React Query mutation) barqaror kalit yuborsin (`useMemo`/`useState` bilan, savdodagi kabi), `onConflictDoNothing` bilan qaytadan urinish dublikat yaratmasin.

```sql
ALTER TABLE returns    ADD COLUMN IF NOT EXISTS idempotency_key text;
ALTER TABLE transfers  ADD COLUMN IF NOT EXISTS idempotency_key text;
ALTER TABLE purchases  ADD COLUMN IF NOT EXISTS idempotency_key text;
CREATE UNIQUE INDEX IF NOT EXISTS idx_returns_idem   ON returns   (idempotency_key) WHERE idempotency_key IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_transfers_idem ON transfers (idempotency_key) WHERE idempotency_key IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_purchases_idem ON purchases (idempotency_key) WHERE idempotency_key IS NOT NULL;
```

```ts
// insert values ga idempotencyKey qo'shing + .onConflictDoNothing({ target: ...idempotencyKey })
// natija bo'sh bo'lsa (takror) — mavjud yozuvni qaytaring, 200. Klientda: sales-v2 dagi
// `idempotencyKey: ${Date.now()}-${crypto.randomUUID()}` naqshini ishlating.
```

> Ustuvorlik: qaytarish eng muhim (pul chiqadi), keyin xarid (WAC buziladi), keyin ko'chirish (faqat ichki stock).

---

## 16. Yuk (shipment) va kassa ledger — dizayn izohi (defekt emas, aniqlik uchun)

**Kuzatuv:** `POST /api/shipments/:id/close` va `POST /api/purchases` xarid yozuvi va ombor qoldig'ini yaratadi, mahsulot tannarxini (WAC) yangilaydi va yetkazib beruvchi jamini oshiradi — lekin **kassa ledger'iga (`cash_movements`) hech narsa yozmaydi**. Rasxod, oylik va savdo esa ledger'ga yozadi.

**Baho — bu to'g'ri:** tovar qabul qilish (goods receipt) pul chiqishi emas; yetkazib beruvchiga to'lov alohida oqim (`purchase_orders` / `purchase_order_payments`) orqali kuzatiladi. Ya'ni ombor qiymati (WAC) va kassa oqimi ataylab ajratilgan — bu to'g'ri buxgalteriya. Faqat shuni ta'kidlash kerak: **Kassa sahifasidagi "chiqim" xalqaro yuk tannarxini o'z ichiga olmaydi** — u yetkazib beruvchiga haqiqiy to'lov qilinganda ko'rinadi. Hujjatga (ARCHITECTURE.md, INTEGRATION.md) shu farqni bir jumla bilan qo'shish foydali, aks holda direktor "nega bu oyda katta yuk keldi-yu, kassada chiqim yo'q?" deb adashishi mumkin.

---

## 17. Uchinchi bosqichda tasdiqlangan kuchli tomonlar

- **Yuk yopish (`POST /:id/close`)** — namunali atomiklik: `shipments` qatori `FOR UPDATE` bilan qulflanadi, status `draft` ekani qayta tekshiriladi (poyga yo'q), har satr mahsuloti mavjudligi tasdiqlanadi (soxta ID → xato), **WAC har satr uchun `products` qatorini `FOR UPDATE` bilan o'qib** hisoblanadi (bir mahsulot bir necha satrda kelsa ketma-ket zanjir to'g'ri chiqadi), `inventory_balances` `ON CONFLICT` bilan atomik oshadi (birinchi-balans poygasi yo'q), landed narx lokatsiyalarga metr nisbatida bo'linadi va **oxirgi lokatsiya yaxlitlash farqini yutadi** (jami = landed).
- **Real vs billed metr** — `qty_meters` (hisob-faktura) va `received_meters` (real rulonlar) qat'iy ajratilgan; landed/metr **real** metrga bo'linadi (faqat real metr sotiladi); real metr ≤ 0 bo'lsa aniq xato bilan to'xtaydi (jimgina 0 emas).
- **Landed-cost taqsimlash (`shared/landed-cost.ts`)** — overhead uch asosda (qiymat/vazn/metr) taqsimlanadi, aqlli fallback zanjiri (vazn yo'q → qiymat → metr → teng ulush), qo'lda tan narxli satrlar overhead'dan chetda (yagona manba — invoys), `safeDiv` bilan 0'ga bo'linish yo'q, ogohlantirishlar qaytariladi.
- **WAC (`shared/wac.ts`)** — eski qoldiq/tannarx ≤ 0 bo'lsa to'g'ridan-to'g'ri kelgan narx; 2 kasrgacha yaxlitlash; alohida test fayli (`wac.test.ts`) chegara holatlarni qamraydi.
- **Qaytarish (`POST /api/returns`)** — savdo qatori `FOR UPDATE`, qaytarilgan metr **va** pul kümülativ tekshiriladi (sotilgandan oshmaydi), "Qarzdan ayirildi" ochiq qarzdan oshmaydi, cash-basis kirim buzilmaydi (fantom foyda/zarar yo'q) — mantiq alohida test qilinadigan `computeReturnSaleAdjustment` pure funksiyada.
- **Qoralama himoyasi** — yuk faqat `draft` holatida tahrirlanadi/o'chiriladi; yopilgan yuk o'zgarmas (immutable); shartli DELETE (`status='draft'` bilan) poyga-xavfsiz.

---

# To'rtinchi bosqich — AI xizmatlari, anomaliya, kredit/gap/zakot

Auditning to'rtinchi bo'limi: `server/ai-assistant-tools.ts`, `server/routes/ai.ts` (chat/ovoz/haftalik hisobot), `server/anomaly-detection-service.ts`, `server/routes/loans-gap-zakat.ts` (kredit/gap/zakot — real pul).

---

## 18-topilma (O'RTA, idempotency mavzusining yakuni): Kredit va zakot to'lov YARATISH idempotency'siz — gap-round esa to'g'ri himoyalangan

**Fayl:** `server/routes/loans-gap-zakat.ts`

**Muammo va ichki taqqoslash (bir faylning ichida uch xil naqsh):**

| Endpoint | Idempotent? | Nega |
|---|---|---|
| `PATCH /api/gap-rounds/:id` (paid=true) | ✅ **Ha** | `if (req.body.paid === true && !round.paidAt)` — `paidAt` guard: qayta urinish allaqachon to'langan raundni ko'rib o'tkazib yuboradi |
| `POST /api/loans/:id/payments` | ❌ Yo'q | har chaqiruvda yangi `loan_payments` + `expenses` + kassa 'out'; tarmoq qayta urinishida **ikki marta** to'lov |
| `POST /api/zakat/:year/payments` | ❌ Yo'q | xuddi shunday — ikki marta `zakat_payments` + xarajat + kassa chiqim |

Ta'sir: kredit yoki zakot to'lovi tarmoq uzilishida qayta yuborilsa — **ikki marta pul kassadan chiqadi** va P&L'da ikki marta xarajat. Kredit avtomatik yopilishi `SUM`dan hisoblangani uchun status to'g'ri qoladi, lekin **pul oqimi va foyda hisoboti buziladi**.

**Yechim — gap-round naqshini takrorlash:** kredit/zakot to'lov yaratishda ham server tomondan tabiiy guard yoki `idempotency_key` ishlating. Eng sodda variant — 15/13-topilmadagi umumiy yechim (nullable-unique `idempotency_key` + `onConflictDoNothing`) bu ikki endpoint uchun ham. Bu 13 (rasxod), 15 (qaytarish/ko'chirish/xarid) va 18 (kredit/zakot) topilmalarini bitta umumiy naqsh bilan yopadi.

> **Muhim xulosa:** idempotency bo'shliqlari **tizimli** — kod bazasida ikki toifa bor: (a) idempotency **bor** — savdo (`idempotency_key` unique), kassa transfer/collect/exchange (`dedupe_key`), oylik (unique worker+period), gap-round (`paidAt` guard), haftalik AI hisobot (hafta bo'yicha kesh); (b) idempotency **yo'q** — kassa qo'lda kirim, rasxod, qaytarish/ko'chirish/xarid, kredit/zakot to'lov. Barcha "yo'q" holatlar bitta umumiy `idempotency_key` naqshi bilan yopiladi.

---

## 19. To'rtinchi bosqichda tasdiqlangan kuchli tomonlar

- **AI xarajat nazorati (`ai.ts`)** — barcha AI endpointlari **faqat direktor** + `aiWorkerRateLimit`; `/api/ask-ai` qo'shimcha per-direktor limit (10/daqiqa); haftalik hisobot **idempotent** (shu hafta uchun mavjud bo'lsa OpenAI'ga bormasdan keshdan qaytaradi, `force` bilan majburlanadi — behuda to'lov yo'q); TTS SHA-256 kesh (LRU, 30 element, 30 daqiqa); STT hajm (25 MB) **va** davomiylik (60s server tomonda) chegaralari — non-browser klient aylanib o'tolmaydi.
- **AI biznes vositalari (`ai-assistant-tools.ts`)** — faqat o'qish; barcha limit `clampLimit` (max 50); `ilike` parametr bilan bog'langan (SQL injection yo'q); har vosita `try/catch` bilan xatoni ushlaydi; sana `safeDate` bilan validatsiya qilinadi.
- **Anomaliya skoreri (`anomaly-detection-service.ts`)** — savdodan keyin fonda (`setImmediate`, savdoni bloklamaydi); **idempotent qayta baholash** (ochiq anomaliyalarni o'chiradi, `reviewed` qatorlarni saqlaydi); `location_switch_burst` xodim × kun bo'yicha bir marta; har qoida `try/catch` — bittasi xato bersa qolganlari davom etadi; skor `0.99` ga clamp qilinadi.
- **Kredit/gap/zakot to'lovlari** — hammasi tranzaksiya ichida: xarajat + to'lov yozuvi + kassa 'out' atomik; tannarx/summa tahriri `FOR UPDATE` bilan qulflangan xarajatdan diff hisoblab kompensatsiya qiladi (ledger va P&L ajralmaydi); bekor qilishda teskari 'in' (ledger qatori o'chirilmaydi); to'lovi bor kredit/gap **o'chirilmaydi** (409, avval to'lovni o'chirish kerak); status har doim `SUM`dan qayta hisoblanadi (qayta ochish ham).
- **Zakot hisobi** — `total × 2.5%`, yil bo'yicha upsert (`ON CONFLICT (year)`), status `paid_uzs` vs `zakat_amount_uzs` dan avtomatik.

---

## Yakuniy xulosa (4 bosqich, ~40 fayl)

Audit ERP'ning barcha asosiy modullarini qamradi: auth, savdo, kassa, public, xodimlar, oylik, rasxod, MCP OAuth, yuk/landed-cost, inventar, AI, anomaliya, kredit/gap/zakot. **Kod arxitekturasi juda yuqori darajada** — tranzaksiyalar, `FOR UPDATE` qulflar, WAC, atomik kassa juftliklari, XSS himoyasi, PKCE OAuth, keng test qamrovi va faol threat-model jarayoni.

Topilgan 16 ta amaliy kamchilik **ikki aniq toifaga** tushadi:

1. **Idempotency bo'shliqlari** (topilma 3, 13, 15, 18) — bitta umumiy `idempotency_key` naqshi bilan yopiladi. **Eng ko'p pul-ta'sirli guruh.**
2. **Konfiguratsiya/ishonchlilik/xavfsizlik** (topilma 1, 2, 12) — savdo rate-limiter IP xatosi, production JWT_SECRET, OAuth PIN brute-force yuzasi. **Eng tez tuzatiladigan, eng katta ta'sirli guruh.**

Qolgan mayda topilmalar (5–9, 14, 16) — QR tasodifiylik, xotira tozalash, sana validatsiya, log maxfiyligi, hujjat nomuvofiqliklari va dizayn izohlari.

**Tavsiya:** avval 1, 2, 12 (bir necha soatlik ish, katta ta'sir), keyin idempotency guruhi (3/13/15/18 — bitta migratsiya + umumiy helper), so'ng qolganlari.
