# Muxtasham ERP — Tuzatish vazifalari (ustuvorlik bo'yicha)

> Bu ro'yxat [`MUXTASHAM_ERP_AUDIT.md`](./MUXTASHAM_ERP_AUDIT.md) auditidagi 16 ta topilmani
> **mustaqil, bajarishga tayyor vazifalarga** ajratadi. Har bir vazifani alohida qo'llash mumkin.
> To'liq kod va sabab tushuntirishlari auditda; bu yerda faqat **nima qilish** va **qanday tekshirish**.
>
> **Belgilar:** 🔴 P0 (darhol) · 🟠 P1 (keyingi) · 🟡 P2 (tozalash)
> Har vazifada: **Fayl(lar)** · **Nima qilish** · **Tekshirish (bajarildi deb hisoblash sharti)**

---

## 🔴 P0 — Darhol (kam kod, katta ta'sir)

### Vazifa 1 — Savdo rate-limiter'ni xodim bo'yicha to'g'rilash
- **Topilma:** #1 · **Fayl:** `server/index.ts` (`salesLimiter`)
- **Muammo:** Limiter `requireAuth`dan oldin ishlaydi, `req.auth` hali `undefined` — shuning uchun 30/daqiqa limit amalda **IP bo'yicha** hisoblanadi (bitta Wi-Fi'dagi hamma sotuvchi limitni bo'lishadi) va GET so'rovlar ham sanaladi.
- **Nima qilish:**
  1. `keyGenerator`da `getAuthFromRequest(req)?.workerId ?? ipKeyGenerator(...)` ishlating (`apiLimiter` bilan bir xil usul).
  2. `skip: (req) => req.method !== "POST"` qo'shing — faqat savdo yaratish cheklansin.
- **Tekshirish:** Bitta xodim tokeni bilan 1 daqiqada 30+ POST → 429; boshqa xodim tokeni bilan bir vaqtda POST → **bloklanmaydi**; GET `/api/sales` → limitga ta'sir qilmaydi.

### Vazifa 2 — Production'da JWT_SECRET'ni majburiy qilish
- **Topilma:** #2 · **Fayl:** `server/env.ts`
- **Muammo:** Kalit bo'lmasa server jimgina tasodifiy kalit yaratadi → har restart'da hamma chiqib ketadi; autoscale'da instanslar bir-birining tokenini rad etadi.
- **Nima qilish:** `JWT_SECRET`ni `.optional()` qiling va `.superRefine` bilan `NODE_ENV==="production"` bo'lsa yo'qligini xato deb belgilang (audit #2 dagi tayyor kod). Faqat `development`da vaqtinchalik kalit yaratilsin.
- **Tekshirish:** `NODE_ENV=production` + `JWT_SECRET` yo'q → server **ishga tushmaydi** (aniq xato bilan); `development`da → avvalgidek vaqtinchalik kalit bilan ishlaydi; kalit mavjud bo'lsa → ikkalasida ham normal.

### Vazifa 3 — OAuth PIN formasini asosiy login bloklashiga ulash
- **Topilma:** #12 · **Fayl:** `server/auth.ts`, `server/mcp-oauth.ts` (`authorizePost`)
- **Muammo:** `POST /oauth/authorize` direktor PIN'ini 20/daqiqa limit bilan tekshiradi, lekin asosiy `loginAttempts` (5/15daq + blok) mexanizmiga ulanmagan — PIN'ni bu yo'l orqali tezroq tanlash mumkin.
- **Nima qilish:**
  1. `auth.ts`da `checkLoginLock(ip)`, `recordLoginFailure(ip)`, `clearLoginAttempts(ip)` eksport qiling (audit #12 dagi kod).
  2. `authorizePost` boshida `checkLoginLock` bilan blokni tekshiring; PIN xato bo'lsa `recordLoginFailure`, muvaffaqiyatda `clearLoginAttempts`.
- **Tekshirish:** `/oauth/authorize`ga 5 marta noto'g'ri PIN → keyingi urinish 429 (blok); shu IP'dan `/api/workers/auth` ham bloklangan bo'ladi (umumiy hisoblagich).

---

## 🟠 P1 — Idempotency guruhi (bitta migratsiya + umumiy naqsh)

> **Umumiy yondashuv:** har jadvalga nullable-unique `idempotency_key` ustuni + klient barqaror kalit yuboradi
> (`useMemo`/`useState`, savdodagi `${Date.now()}-${crypto.randomUUID()}` naqshi) + server `onConflictDoNothing`.
> Takror so'rovda mavjud yozuv qaytariladi (200), yangi yozuv **yaratilmaydi**. Bu 4 vazifa bitta migratsiyada birlashtirilishi mumkin.

### Vazifa 4 — Kassa "Qo'lda kirim/chiqim"ga idempotency
- **Topilma:** #3 · **Fayl:** `shared/schema/finance.ts`, `server/routes/cash.ts` (`POST /api/cash/movements`), `client/src/pages/kassa-v2.tsx` (`ManualModal`), `client/src/lib/api.ts`
- **Nima qilish:** `cashManualMovementPayloadSchema`ga `idempotencyKey: z.string().trim().min(8).max(80).optional()`; route'da `postMovement`ga `dedupeKey: v.idempotencyKey ? 'manual:'+v.idempotencyKey : null`; takror (`row===null`) bo'lsa 200 `{ok:true, deduped:true}`; `ManualModal`da kalit yarating va `api.cash.addMovement`ga qo'shing.
- **Tekshirish:** Bir xil `idempotencyKey` bilan ikki marta POST → bitta `cash_movements` qatori; kassa balansi bir marta o'zgaradi.

### Vazifa 5 — Rasxod (expense) yaratishga idempotency
- **Topilma:** #13 · **Fayl:** migratsiya + `shared/schema/finance.ts` (`createExpensePayloadSchema`), `server/routes/expenses.ts` (`POST /api/expenses`), klient rasxod formasi
- **Nima qilish:** `expenses`ga `idempotency_key` ustuni + partial-unique indeks (audit #13 dagi SQL); insert'ga `.onConflictDoNothing({ target: ...idempotencyKey })`; natija bo'sh bo'lsa mavjud rasxodni qaytaring.
- **Tekshirish:** Tarmoq qayta urinishini simulyatsiya qilib bir xil kalit bilan 2 POST → bitta rasxod + bitta kassa 'out'.

### Vazifa 6 — Qaytarish / Ko'chirish / Xaridga idempotency
- **Topilma:** #15 · **Fayl:** migratsiya (3 jadval) + `server/routes/inventory-ops.ts` (`POST /api/returns`, `/api/transfers`, `/api/purchases`), tegishli klient formalari
- **Nima qilish:** `returns`, `transfers`, `purchases` jadvallariga `idempotency_key` + partial-unique indeks (audit #15 dagi SQL); har uch insert'ga `onConflictDoNothing`; klientda barqaror kalit.
- **Tekshirish:** **Qisman** qaytarishni (masalan 3m/10m) bir xil kalit bilan 2 marta yuborish → bitta qaytarish, bitta restock, bitta pul qaytishi. Xarid 2 marta → WAC bir marta o'zgaradi.
- **Ustuvorlik ichida:** avval `returns` (pul chiqadi), keyin `purchases` (WAC), keyin `transfers`.

### Vazifa 7 — Kredit va Zakot to'lov yaratishga idempotency
- **Topilma:** #18 · **Fayl:** migratsiya + `server/routes/loans-gap-zakat.ts` (`POST /api/loans/:id/payments`, `POST /api/zakat/:year/payments`)
- **Nima qilish:** `loan_payments` va `zakat_payments`ga `idempotency_key` + partial-unique indeks; insert'larga `onConflictDoNothing`; klientda kalit. **Namuna:** shu fayldagi `gap-rounds` (`paidAt` guard) allaqachon idempotent — o'sha yondashuvni takrorlang.
- **Tekshirish:** Bir xil kalit bilan 2 kredit to'lovi → bitta `loan_payments` + bitta xarajat + bitta kassa 'out'; kredit qoldig'i to'g'ri.

---

## 🟡 P2 — Tozalash va mustahkamlik

### Vazifa 8 — Rulon QR kodlarini kriptografik qilish + unique indeks
- **Topilma:** #5 · **Fayl:** `server/qr-service.ts` + migratsiya
- **Nima qilish:** `Math.random` o'rniga `crypto.randomBytes(5).toString("hex")` (audit #5); `product_rolls.qr_code`ga `CREATE UNIQUE INDEX IF NOT EXISTS`.
- **Tekshirish:** Yangi rulonlar `MX-` + 10 hex; unique indeks yaratiladi; mavjud dublikat bo'lsa migratsiya xato bermasin (avval tekshiring).

### Vazifa 9 — Xotira xaritalarini davriy tozalash
- **Topilma:** #6 · **Fayl:** `server/auth.ts` (`loginAttempts`), shuningdek `server/routes/ai.ts` (`askAiHits`) ham shu naqsh
- **Nima qilish:** `setInterval(..., 60*60*1000).unref()` bilan muddati o'tgan yozuvlarni tozalang (audit #6).
- **Tekshirish:** Uzoq ishlaganda xarita o'smaydi (muddati o'tgan IP'lar o'chadi); funksionallik o'zgarmaydi.

### Vazifa 10 — Kassa sana filtrini validatsiya qilish
- **Topilma:** #7 · **Fayl:** `server/cash-service.ts` (`listMovements`, `getMoneySummary`)
- **Nima qilish:** `new Date(f.from)` natijasini `isNaN(getTime())` bilan tekshiring; noto'g'ri sana → filtрni o'tkazib yuboring (500 bermasin) — audit #7.
- **Tekshirish:** `?from=abc` → 500 emas, balki sana filtrisiz normal javob.

### Vazifa 11 — Public mahsulot JSON'idan ortiqcha base64 rasmni olib tashlash
- **Topilma:** #9 · **Fayl:** `server/routes/public.ts` (`GET /api/public/product/:id`)
- **Nima qilish:** `photoUrl` mavjud bo'lsa `photoDataUrl: null` qaytaring (audit #9).
- **Tekshirish:** `photoUrl` bor mahsulot javobida `photoDataUrl` yo'q (kichikroq javob); `photoUrl` yo'q bo'lsa — avvalgidek base64.

### Vazifa 12 — Production'da API javob tanasini log'ga yozmaslik
- **Topilma:** #8 · **Fayl:** `server/index.ts` (logging middleware)
- **Nima qilish:** Javob tanasini log'ga qo'shishni `env.NODE_ENV !== "production"` sharti bilan o'rang (audit #8).
- **Tekshirish:** `production`da `/api` loglari status + davomiylikni ko'rsatadi, lekin javob tanasini emas; `development`da — avvalgidek.

### Vazifa 13 — Hujjatlardagi nomuvofiqliklarni tuzatish
- **Topilma:** #10, #16 · **Fayl:** `INTEGRATION.md`, `Muxtasham_Tavsif.txt`, `docs/ARCHITECTURE.md`
- **Nima qilish:**
  - `INTEGRATION.md`: `/api/public/products/:id` → `/api/public/product/:id` (birlik); "narx chiqmaydi" → "public sahifa narxni qaytaradi (ataylab)"; `Idempotency-Key` **header** → **body**dagi `idempotencyKey`.
  - `Muxtasham_Tavsif.txt`: "JWT 24 soat" → 8 soat; "4 raqamli PIN" → kamida 6 belgi; "5 daqiqa blok" → 15 daqiqa.
  - `ARCHITECTURE.md`/`INTEGRATION.md`: yuk (shipment) yopish va xarid **kassa ledger'iga yozmasligini** bir jumla bilan tushuntiring (tovar qabul qilish ≠ pul chiqishi; to'lov alohida oqim) — audit #16.
- **Tekshirish:** Hujjatlar kodga mos; tashqi integrator to'g'ri endpoint nomini ko'radi.

---

## Bajarish tartibi (tavsiya)

1. **P0 (1–3)** — bir necha soatlik ish, xavfsizlik/ishonchlilikка darhol ta'sir.
2. **P1 idempotency (4–7)** — **bitta migratsiya faylida** barcha `idempotency_key` ustunlarini qo'shing, keyin route'lar va klientni yangilang. Umumiy helper yozish mumkin.
3. **P2 (8–13)** — mustaqil, istalgan tartibda.

## Umumiy eslatmalar
- Har bir server o'zgarishidan keyin tegishli testni ishlating (`server/__tests__/`, `vitest`).
- Migratsiyalar `IF NOT EXISTS` bilan idempotent bo'lsin (loyiha uslubiga mos).
- Klient idempotency kaliti **modal ochilganda bir marta** yaratilsin (`useMemo(...,[])` yoki `useState`), lekin summa/payload o'zgarsa yangilanishi mumkin (audit #4 ga qarang).
- Commit xabarlari va kod izohlari inglizcha bo'lishi mumkin; faqat foydalanuvchi ko'radigan matn o'zbekcha.
