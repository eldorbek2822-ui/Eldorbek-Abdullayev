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
2. **3-topilma** — keyingi ish sessiyasida (sxema + route + klient, ~30 daqiqa).
3. **4–9** — navbatdagi tozalash pass'ida.
4. **10** — hujjatlarni yangilash (INTEGRATION.md tashqi integratorlar uchun manba, noto'g'ri endpoint nomi ularni adashtiradi).
