const express = require("express");
const fs = require("fs");
const path = require("path");

const app = express();app.use((req, res, next) => {
const origin = req.headers.origin;
if (origin) { res.setHeader("Access-Control-Allow-Origin", origin); res.setHeader("Vary", "Origin"); }
res.setHeader("Access-Control-Allow-Credentials", "true");
res.setHeader("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS");
res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");

if (req.method === "OPTIONS") {
return res.sendStatus(204);
}

next();
});
const PORT = process.env.PORT || 3000;
const DATA_DIR = process.env.DATA_DIR || __dirname;
fs.mkdirSync(DATA_DIR, { recursive: true });
function writeJson(file, value) {
  const temp = file + ".tmp";
  fs.writeFileSync(temp, JSON.stringify(value, null, 2));
  fs.renameSync(temp, file);
}
const DB = path.join(DATA_DIR, "orders.json");

app.use(express.json({ limit: "50mb" }));

// Admin authentication: signed, expiring HttpOnly cookie. Never store the password in HTML.
const ADMIN_COOKIE = "mm_admin_session";
const adminLoginAttempts = new Map();
function safeEqual(a, b) {
  const aa = Buffer.from(String(a)); const bb = Buffer.from(String(b));
  return aa.length === bb.length && require("crypto").timingSafeEqual(aa, bb);
}
function adminToken(exp) {
  const payload = String(exp);
  const sig = require("crypto").createHmac("sha256", process.env.ADMIN_SESSION_SECRET).update(payload).digest("hex");
  return payload + "." + sig;
}
function validAdminSession(req) {
  const auth = String(req.headers.authorization || "");
  const bearer = auth.match(/^Bearer\s+(.+)$/i);
  const raw = String(req.headers.cookie || "").split(";").map(x => x.trim()).find(x => x.startsWith(ADMIN_COOKIE + "="));
  const token = bearer ? bearer[1].trim() : (raw ? decodeURIComponent(raw.slice(ADMIN_COOKIE.length + 1)) : "");
  if (!token) return false;
  const parts = token.split(".");
  if (parts.length !== 2 || !/^\d+$/.test(parts[0])) return false;
  const exp = Number(parts[0]);
  if (!Number.isSafeInteger(exp) || exp <= Date.now() || exp > Date.now() + 13 * 60 * 60 * 1000) return false;
  const expected = require("crypto").createHmac("sha256", process.env.ADMIN_SESSION_SECRET).update(parts[0]).digest("hex");
  return safeEqual(parts[1], expected);
}
function requireAdmin(req, res, next) {
  if (!process.env.ADMIN_PASSWORD || !process.env.ADMIN_SESSION_SECRET) {
    return res.status(503).json({ ok: false, error: "Admin security is not configured. Set ADMIN_PASSWORD and ADMIN_SESSION_SECRET in Render Environment." });
  }
  if (!validAdminSession(req)) return res.status(401).json({ ok: false, error: "Admin login required. Please sign in again." });
  next();
}
app.post("/api/admin/login", (req, res) => {
  const ip = String(req.ip || req.socket?.remoteAddress || "unknown");
  const now = Date.now();
  const record = adminLoginAttempts.get(ip) || { count: 0, until: 0 };
  if (record.until > now && record.count >= 8) return res.status(429).json({ ok: false, error: "Too many login attempts. Try again after 15 minutes." });
  const configured = process.env.ADMIN_PASSWORD;
  const supplied = String(req.body?.password || "");
  if (!configured || !process.env.ADMIN_SESSION_SECRET) return res.status(503).json({ ok: false, error: "Admin security is not configured on the server." });
  if (!safeEqual(supplied, configured)) {
    record.count = record.until > now ? record.count + 1 : 1;
    record.until = now + 15 * 60 * 1000;
    adminLoginAttempts.set(ip, record);
    return res.status(401).json({ ok: false, error: "Password galat hai." });
  }
  adminLoginAttempts.delete(ip);
  const expires = now + 12 * 60 * 60 * 1000;
  const token = adminToken(expires);
  res.setHeader("Set-Cookie", ADMIN_COOKIE + "=" + encodeURIComponent(token) + "; HttpOnly; Secure; SameSite=None; Path=/; Max-Age=43200");
  res.setHeader("Cache-Control", "no-store");
  res.json({ ok: true, token, expiresAt: new Date(expires).toISOString() });
});
app.post("/api/admin/logout", (req, res) => {
  res.setHeader("Set-Cookie", ADMIN_COOKIE + "=; HttpOnly; Secure; SameSite=None; Path=/; Max-Age=0");
  res.setHeader("Cache-Control", "no-store");
  res.json({ ok: true });
});

const MEDIA_DIR = path.join(DATA_DIR, "media");
fs.mkdirSync(MEDIA_DIR, { recursive: true });
app.use("/media", express.static(MEDIA_DIR, { maxAge: "1d", immutable: true }));
app.use(express.static(__dirname));

function readOrders() {
  try {
    return JSON.parse(fs.readFileSync(DB, "utf8"));
  } catch {
    return [];
  }
}

function saveOrders(orders) {
  writeJson(DB, orders);
}

const DELIVERY_BOYS_DB = path.join(DATA_DIR, "delivery-boys.json");
function readDeliveryBoys() {
  try {
    const value = JSON.parse(fs.readFileSync(DELIVERY_BOYS_DB, "utf8"));
    return Array.isArray(value) ? value : [];
  } catch {
    return [];
  }
}
app.get("/api/delivery-boys", requireAdmin, (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  res.json(readDeliveryBoys());
});
app.put("/api/delivery-boys", requireAdmin, (req, res) => {
  const list = req.body?.deliveryBoys ?? req.body;
  if (!Array.isArray(list) || list.length > 500) {
    return res.status(400).json({ ok: false, error: "deliveryBoys must be an array of at most 500 entries." });
  }
  const clean = list.map((item) => ({
    id: String(item?.id || "").trim().slice(0, 80),
    name: String(item?.name || "").trim().slice(0, 120),
    phone: String(item?.phone || "").trim().slice(0, 24),
    addedAt: String(item?.addedAt || "").slice(0, 40)
  })).filter((item) => item.id && item.name && /^\+?[0-9]{10,15}$/.test(item.phone));
  writeJson(DELIVERY_BOYS_DB, clean);
  res.setHeader("Cache-Control", "no-store");
  res.json({ ok: true, deliveryBoys: clean });
});

app.post("/api/delivery-login", (req, res) => {
  const mobile = String(req.body?.mobile || "").trim();
  const pin = String(req.body?.pin || "").trim();
  const configuredPin = process.env.DELIVERY_BOY_PIN;
  if (!configuredPin) return res.status(503).json({ ok: false, error: "Delivery Boy login is not configured on the server." });
  if (!/^\+?[0-9]{10,15}$/.test(mobile)) return res.status(400).json({ ok: false, error: "Enter a valid registered mobile number." });
  if (!pin || pin !== configuredPin) return res.status(401).json({ ok: false, error: "PIN galat hai." });
  res.setHeader("Cache-Control", "no-store");
  res.json({ ok: true, mobile });
});

// Public merchant details only; the actual UPI ID is configured privately in Render env vars.
app.get("/api/payment-settings", (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  res.json({ payeeName: "MeenaMa Delivery", merchantUpi: String(process.env.MEENAMA_MERCHANT_UPI || "Q11922473@ybl").trim() });
});

const PRICING_DB = path.join(DATA_DIR, "delivery-settings.json");
const DEFAULT_PRICING = { deliveryMode: "slabs", deliveryPricingMode: "slabs", deliveryFee: 15, lowThreshold: 199, lowFee: 15, midThreshold: 499, midFee: 10, includedKm: 2, perKmFee: 5, minDeliveryFee: 15, maxDeliveryFee: 60, freeDeliveryAbove: 0, handlingFee: 0, platformFee: 0, surgeFee: 0, minimumOrder: 0, businessStatus: "open" };
function readPricing() { try { return { ...DEFAULT_PRICING, ...JSON.parse(fs.readFileSync(PRICING_DB, "utf8")) }; } catch { return { ...DEFAULT_PRICING }; } }
function savePricing(value) { const prior = readPricing(); const clean = { ...prior }; for (const key of ["deliveryFee","lowThreshold","lowFee","midThreshold","midFee","includedKm","perKmFee","minDeliveryFee","maxDeliveryFee","freeDeliveryAbove","handlingFee","platformFee","surgeFee","minimumOrder"]) { const raw = value[key] === undefined ? prior[key] : value[key]; const n = Number(raw); if (!Number.isFinite(n) || n < 0) return null; clean[key] = n; } clean.deliveryPricingMode = value.deliveryPricingMode === "distance" || value.deliveryMode === "distance" ? "distance" : (value.deliveryPricingMode || prior.deliveryPricingMode || "slabs"); clean.deliveryMode = clean.deliveryPricingMode === "distance" ? "distance" : (value.deliveryMode === "fixed" ? "fixed" : "slabs"); if (clean.midThreshold < clean.lowThreshold || clean.maxDeliveryFee < clean.minDeliveryFee) return null; clean.businessStatus = value.businessStatus === "closed" ? "closed" : "open"; writeJson(PRICING_DB, clean); return clean; }
app.get("/api/delivery-settings", (req, res) => { res.setHeader("Cache-Control", "no-store"); res.json(readPricing()); });
app.put("/api/delivery-settings", requireAdmin, (req, res) => { const settings = savePricing(req.body || {}); if (!settings) return res.status(400).json({ ok: false, error: "Invalid delivery pricing settings" }); res.json({ ok: true, settings }); });
// Backward-compatible alias used by the current green Admin HTML.
app.get("/api/settings", (req, res) => { res.setHeader("Cache-Control", "no-store"); res.json(readPricing()); });
app.put("/api/settings", requireAdmin, (req, res) => { const settings = savePricing(req.body || {}); if (!settings) return res.status(400).json({ ok: false, error: "Invalid delivery pricing settings" }); res.json({ ok: true, settings }); });

app.get("/api/health", (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  res.json({ ok: true, app: "MeenaMa Delivery API", persistentStorage: Boolean(process.env.DATA_DIR), dataDirectoryConfigured: Boolean(process.env.DATA_DIR) });
});

// Shared product catalogue used by the existing Admin and Customer apps.
// When DATABASE_URL is configured, PostgreSQL (Neon) is the durable source of truth.
// The JSON file remains as a backwards-compatible fallback when no database is configured.
const PRODUCTS_DB = path.join(DATA_DIR, "products.json");
function readProducts() { try { const v = JSON.parse(fs.readFileSync(PRODUCTS_DB, "utf8")); return Array.isArray(v) ? v : []; } catch { return []; } }
function saveProducts(items) { writeJson(PRODUCTS_DB, items); }

let productsPool = null;
let productsDbReady = null;
if (process.env.DATABASE_URL) {
  const { Pool } = require("pg");
  productsPool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: { rejectUnauthorized: false },
    max: 5,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 10000
  });
  productsPool.on("error", (error) => console.error("Neon products pool error:", error.message));
}
async function ensureProductsDb() {
  if (!productsPool) return;
  if (!productsDbReady) {
    productsDbReady = (async () => {
      await productsPool.query(`
        CREATE TABLE IF NOT EXISTS meenama_products (
          id SMALLINT PRIMARY KEY CHECK (id = 1),
          items JSONB NOT NULL DEFAULT '[]'::jsonb,
          updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
      `);
      // Import the existing JSON catalogue only when the Neon row does not exist.
      // Never replace an existing Neon catalogue with an empty local file.
      const legacyProducts = readProducts();
      await productsPool.query(
        "INSERT INTO meenama_products (id, items) VALUES (1, $1::jsonb) ON CONFLICT (id) DO NOTHING",
        [JSON.stringify(legacyProducts)]
      );
    })().catch((error) => {
      productsDbReady = null;
      throw error;
    });
  }
  await productsDbReady;
}
async function loadProducts() {
  if (!productsPool) return readProducts();
  await ensureProductsDb();
  const result = await productsPool.query("SELECT items FROM meenama_products WHERE id = 1");
  const items = result.rows[0]?.items;
  return Array.isArray(items) ? items : [];
}
async function persistProducts(items) {
  if (!productsPool) {
    saveProducts(items);
    return;
  }
  await ensureProductsDb();
  await productsPool.query(
    "INSERT INTO meenama_products (id, items, updated_at) VALUES (1, $1::jsonb, NOW()) ON CONFLICT (id) DO UPDATE SET items = EXCLUDED.items, updated_at = NOW()",
    [JSON.stringify(items)]
  );
}

// Wholesale-based selling price. Admin can set purchasePrice (or wholesalePrice)
// and marginPercent per product. Default margin is 15% until the owner changes it.
const DEFAULT_PRODUCT_MARGIN_PERCENT = 15;
function productPriceView(product, now = Date.now()) {
  const p = { ...product };
  const costRaw = p.purchasePrice ?? p.wholesalePrice ?? p.costPrice;
  const cost = Number(costRaw);
  const marginRaw = p.marginPercent;
  const margin = marginRaw === undefined || marginRaw === null || marginRaw === "" ? DEFAULT_PRODUCT_MARGIN_PERCENT : Number(marginRaw);
  const hasWholesaleCost = costRaw !== undefined && costRaw !== null && costRaw !== "" && Number.isFinite(cost) && cost >= 0;
  let regularPrice = Number(p.regularPrice ?? p.basePrice);
  if (hasWholesaleCost && Number.isFinite(margin) && margin >= 0 && margin <= 500) {
    regularPrice = Math.round((cost * (1 + margin / 100) + Number.EPSILON) * 100) / 100;
    p.marginPercent = margin;
  } else if (!Number.isFinite(regularPrice) || regularPrice < 0) {
    regularPrice = Number(p.price);
  }
  if (Number.isFinite(regularPrice) && regularPrice >= 0) {
    p.regularPrice = regularPrice;
    p.price = regularPrice;
  }
  const offerPrice = Number(p.offerPrice);
  const starts = p.offerStartsAt || p.startsAt;
  const ends = p.offerEndsAt || p.endsAt || p.timerEnd;
  const startMs = starts ? Date.parse(starts) : NaN;
  const endMs = ends ? Date.parse(ends) : NaN;
  const offerHasDates = (!starts || Number.isFinite(startMs)) && (!ends || Number.isFinite(endMs));
  const offerActive = p.offerActive !== false && Number.isFinite(offerPrice) && offerPrice >= 0 &&
    offerHasDates && (!starts || now >= startMs) && (!ends || now < endMs);
  if (offerActive && Number.isFinite(regularPrice) && offerPrice < regularPrice) {
    p.old = regularPrice;
    p.price = offerPrice;
    p.offerEndsAt = ends || null;
    p.offerActiveNow = true;
  } else {
    p.offerActiveNow = false;
    if (hasWholesaleCost || p.regularPrice !== undefined) {
      p.price = regularPrice;
      if (p.old === regularPrice || p.old === String(regularPrice)) delete p.old;
    }
  }
  return p;
}
app.get("/api/products", async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  try {
    const now = Date.now();
    const products = await loadProducts();
    res.json({ ok: true, products: products.map(p => productPriceView(p, now)) });
  } catch (error) {
    console.error("Could not read products from Neon:", error.message);
    res.status(503).json({ ok: false, error: "Product database is temporarily unavailable. Please try again." });
  }
});
app.put("/api/products", requireAdmin, async (req, res) => {
  const items = req.body && req.body.products;
  if (!Array.isArray(items)) return res.status(400).json({ ok: false, error: "products must be an array" });
  if (items.length > 2000) return res.status(413).json({ ok: false, error: "Too many products" });
  for (const p of items) {
    if (!p || typeof p !== "object" || !String(p.name || "").trim()) return res.status(400).json({ ok: false, error: "Every product needs a name" });
    const costRaw = p.purchasePrice ?? p.wholesalePrice ?? p.costPrice;
    if (costRaw !== undefined && costRaw !== null && costRaw !== "" && (!Number.isFinite(Number(costRaw)) || Number(costRaw) < 0)) {
      return res.status(400).json({ ok: false, error: "Wholesale/purchase price must be a valid non-negative amount." });
    }
    if (p.marginPercent !== undefined && p.marginPercent !== "" && (!Number.isFinite(Number(p.marginPercent)) || Number(p.marginPercent) < 0 || Number(p.marginPercent) > 500)) {
      return res.status(400).json({ ok: false, error: "Margin must be between 0 and 500 percent." });
    }
    for (const field of ["offerStartsAt", "offerEndsAt", "startsAt", "endsAt"]) {
      if (p[field] && !Number.isFinite(Date.parse(p[field]))) return res.status(400).json({ ok: false, error: "Offer start/end date is invalid." });
    }
    if (p.offerPrice !== undefined && p.offerPrice !== "" && (!Number.isFinite(Number(p.offerPrice)) || Number(p.offerPrice) < 0)) {
      return res.status(400).json({ ok: false, error: "Offer price must be a valid non-negative amount." });
    }
  }
  try {
    await persistProducts(items);
    res.setHeader("Cache-Control", "no-store");
    res.json({ ok: true, count: items.length, products: items.map(p => productPriceView(p)) });
  } catch (error) {
    console.error("Could not save products to Neon:", error.message);
    res.status(503).json({ ok: false, error: "Products could not be saved to the database. Please try again; existing products were not replaced." });
  }
});

// Shared Admin support data: extra settings, customer cases and festival display.
const EXTRA_SETTINGS_DB = path.join(DATA_DIR, "extra-settings.json");
function readExtraSettings() { try { const v = JSON.parse(fs.readFileSync(EXTRA_SETTINGS_DB, "utf8")); return v && typeof v === "object" && !Array.isArray(v) ? v : {}; } catch { return {}; } }
app.get("/api/extra-settings", (req, res) => { res.setHeader("Cache-Control", "no-store"); res.json(readExtraSettings()); });
app.put("/api/extra-settings", requireAdmin, (req, res) => {
  const v = req.body;
  if (!v || typeof v !== "object" || Array.isArray(v)) return res.status(400).json({ ok: false, error: "Settings must be an object" });
  const prior = readExtraSettings();
  const clean = {
    ...prior,
    upiId: String(v.upiId ?? prior.upiId ?? "").trim().slice(0, 100),
    upiName: String(v.upiName ?? prior.upiName ?? "").trim().slice(0, 100),
    lowStockLimit: Math.max(0, Math.min(100000, Number(v.lowStockLimit ?? prior.lowStockLimit ?? 5)))
  };
  if (!Number.isFinite(clean.lowStockLimit)) return res.status(400).json({ ok: false, error: "Invalid low-stock limit" });
  if (v.categoryCatalogs !== undefined) {
    if (!v.categoryCatalogs || typeof v.categoryCatalogs !== "object" || Array.isArray(v.categoryCatalogs)) return res.status(400).json({ ok: false, error: "categoryCatalogs must be an object" });
    const size = Buffer.byteLength(JSON.stringify(v.categoryCatalogs), "utf8");
    if (size > 10 * 1024 * 1024) return res.status(413).json({ ok: false, error: "Catalog images are too large. Please use smaller images (10 MB total maximum)." });
    clean.categoryCatalogs = v.categoryCatalogs;
  }
  if (v.mmBestsellerBuckets !== undefined) {
    if (!Array.isArray(v.mmBestsellerBuckets) || v.mmBestsellerBuckets.length !== 4) return res.status(400).json({ ok: false, error: "mmBestsellerBuckets must contain exactly 4 collections" });
    if (Buffer.byteLength(JSON.stringify(v.mmBestsellerBuckets), "utf8") > 10 * 1024 * 1024) return res.status(413).json({ ok: false, error: "Bestseller catalog images are too large (10 MB maximum)." });
    clean.mmBestsellerBuckets = v.mmBestsellerBuckets.map((b, i) => ({
      name: String(b?.name || ("Collection " + (i + 1))).trim().slice(0, 100),
      keys: String(b?.keys || "").trim().slice(0, 1000),
      icon: String(b?.icon || "").slice(0, 30),
      more: String(b?.more || "And More").slice(0, 50),
      image: String(b?.image || "").slice(0, 200000),
      images: Array.isArray(b?.images) ? b.images.slice(0, 6).map(x => String(x || "").slice(0, 200000)) : []
    }));
  }
  if (v.mmProducts !== undefined) {
    if (!Array.isArray(v.mmProducts) || v.mmProducts.length > 2000) return res.status(400).json({ ok: false, error: "mmProducts must be an array (maximum 2000)" });
    if (Buffer.byteLength(JSON.stringify(v.mmProducts), "utf8") > 40 * 1024 * 1024) return res.status(413).json({ ok: false, error: "Legacy product data is too large." });
    clean.mmProducts = v.mmProducts;
  }
  if (v.mmAutoSlidePermission !== undefined) clean.mmAutoSlidePermission = v.mmAutoSlidePermission === true;
  if (v.homePhotoCatalogs !== undefined) {
    if (!Array.isArray(v.homePhotoCatalogs) || v.homePhotoCatalogs.length !== 4) {
      return res.status(400).json({ ok: false, error: "homePhotoCatalogs must contain exactly 4 catalogs" });
    }
    if (Buffer.byteLength(JSON.stringify(v.homePhotoCatalogs), "utf8") > 10 * 1024 * 1024) {
      return res.status(413).json({ ok: false, error: "Home catalog images are too large. Please use smaller images (10 MB total maximum)." });
    }
    clean.homePhotoCatalogs = v.homePhotoCatalogs.map((item, index) => ({
      title: String(item?.title || ("Catalog " + (index + 1))).trim().slice(0, 100),
      image: String(item?.image || "").slice(0, 2500000)
    }));
  }
  if (v.ownerPages !== undefined) {
    if (!Array.isArray(v.ownerPages) || v.ownerPages.length > 100) return res.status(400).json({ ok: false, error: "ownerPages must be an array (maximum 100)" });
    if (Buffer.byteLength(JSON.stringify(v.ownerPages), "utf8") > 2 * 1024 * 1024) return res.status(413).json({ ok: false, error: "Owner pages are too large" });
    clean.ownerPages = v.ownerPages.map((p,i)=>({
      id:String(p.id||("PAGE"+i)).slice(0,80),
      title:String(p.title||"").trim().slice(0,70),
      text:String(p.text||"").trim().slice(0,600),
      image:(()=>{const im=String(p.image||"").trim();if(/^https:\/\//i.test(im))return im.slice(0,2000);if(/^data:image\/(jpeg|png|webp);base64,/i.test(im)&&im.length<=1700000)return im;return "";})(),
      video:(()=>{const vd=String(p.video||"").trim();return /^https:\/\//i.test(vd)?vd.slice(0,2000):"";})(),
      type:["notice","feature","promo","banner"].includes(p.type)?p.type:"notice",
      buttonText:String(p.buttonText||"").trim().slice(0,30),
      buttonUrl:String(p.buttonUrl||"").trim().slice(0,2000),
      placement:["top","afterOffers","afterBest","bottom"].includes(p.placement)?p.placement:"top",
      category:String(p.category||"").trim().slice(0,100),
      active:p.active!==false
    })).filter(p=>p.title);
  }
  if (v.masterConfig !== undefined) {
    const m = v.masterConfig;
    if (!m || typeof m !== "object" || Array.isArray(m)) return res.status(400).json({ ok: false, error: "masterConfig must be an object" });
    if (!Array.isArray(m.items) || m.items.length > 100) return res.status(400).json({ ok: false, error: "masterConfig.items must be an array (maximum 100)" });
    if (!m.features || typeof m.features !== "object" || Array.isArray(m.features)) return res.status(400).json({ ok: false, error: "masterConfig.features must be an object" });
    if (Buffer.byteLength(JSON.stringify(m), "utf8") > 2 * 1024 * 1024) return res.status(413).json({ ok: false, error: "Master settings are too large (2 MB maximum)." });
    const features = {};
    for (const [key, value] of Object.entries(m.features)) {
      if (/^[a-zA-Z0-9_-]{1,60}$/.test(key)) features[key] = value === true;
    }
    clean.masterConfig = {
      version: 1,
      updatedAt: String(m.updatedAt || new Date().toISOString()).slice(0, 40),
      features,
      items: m.items.map((item, index) => {
        const image = String(item?.image || "").trim();
        const safeImage = /^https:\/\//i.test(image) ? image.slice(0, 2000) :
          (/^data:image\/(jpeg|png|webp);base64,/i.test(image) && image.length <= 1700000 ? image : "");
        return {
          id: String(item?.id || ("MC" + index)).slice(0, 80),
          kind: ["page", "section", "button", "banner"].includes(item?.kind) ? item.kind : "section",
          name: String(item?.name || "").trim().slice(0, 70),
          description: String(item?.description || "").trim().slice(0, 600),
          action: String(item?.action || "").trim().slice(0, 2000),
          image: safeImage,
          order: Math.max(1, Math.min(9999, Number(item?.order) || 1)),
          visible: item?.visible !== false
        };
      }).filter(item => item.name)
    };
  }
  if (v.catalogCategories !== undefined) {
    if (!Array.isArray(v.catalogCategories) || v.catalogCategories.length > 300) return res.status(400).json({ ok: false, error: "catalogCategories must be an array (maximum 300)" });
    clean.catalogCategories = v.catalogCategories.map(x => String(x || "").trim().slice(0, 100)).filter(Boolean);
  }
  // Persist side-category catalog photos and nested category/variety structure.
  // These are required by the existing Admin and Customer HTML apps.
  if (v.sideCategoryCatalogs !== undefined) {
    if (!v.sideCategoryCatalogs || typeof v.sideCategoryCatalogs !== "object" || Array.isArray(v.sideCategoryCatalogs)) {
      return res.status(400).json({ ok: false, error: "sideCategoryCatalogs must be an object" });
    }
    if (Buffer.byteLength(JSON.stringify(v.sideCategoryCatalogs), "utf8") > 10 * 1024 * 1024) {
      return res.status(413).json({ ok: false, error: "Side catalog images are too large. Please use smaller images (10 MB total maximum)." });
    }
    clean.sideCategoryCatalogs = v.sideCategoryCatalogs;
  }
  if (v.mmShopStructure !== undefined) {
    if (!v.mmShopStructure || typeof v.mmShopStructure !== "object" || Array.isArray(v.mmShopStructure)) {
      return res.status(400).json({ ok: false, error: "mmShopStructure must be an object" });
    }
    if (Buffer.byteLength(JSON.stringify(v.mmShopStructure), "utf8") > 2 * 1024 * 1024) {
      return res.status(413).json({ ok: false, error: "Category structure is too large." });
    }
    clean.mmShopStructure = v.mmShopStructure;
  }
  // Customer home banners: media is uploaded separately to /api/display-media; settings store hosted URLs only.
  if (v.mmCustomerBanners !== undefined) {
    if (!Array.isArray(v.mmCustomerBanners) || v.mmCustomerBanners.length > 20) return res.status(400).json({ ok: false, error: "mmCustomerBanners must be an array (maximum 20)." });
    clean.mmCustomerBanners = v.mmCustomerBanners.map((b, i) => {
      const url = String(b?.url || b?.data || "").trim();
      if (!/^https:\/\//i.test(url)) throw new Error("Banner " + (i + 1) + " needs a hosted HTTPS media URL. Re-upload it.");
      const type = b?.type === "video" ? "video" : "image";
      const placement = ["top", "afterOffers", "afterBest", "bottom"].includes(b?.placement) ? b.placement : "top";
      return { id: String(b?.id || ("MMB" + Date.now() + i)).slice(0, 80), name: String(b?.name || ("Banner " + (i + 1))).slice(0, 160), type, url: url.slice(0, 2000), active: b?.active !== false, placement, speed: Math.max(2, Math.min(20, Number(b?.speed) || 4)), actionType: ["none", "category", "link"].includes(b?.actionType) ? b.actionType : "none", action: String(b?.action || "").trim().slice(0, 500) };
    });
  }
  writeJson(EXTRA_SETTINGS_DB, clean);
  res.setHeader("Cache-Control", "no-store");
  res.json({ ok: true, settings: clean });
});

const CASES_DB = path.join(DATA_DIR, "cases.json");
function readCases() { try { const v = JSON.parse(fs.readFileSync(CASES_DB, "utf8")); return Array.isArray(v) ? v : []; } catch { return []; } }
app.get("/api/cases", requireAdmin, (req, res) => { res.setHeader("Cache-Control", "no-store"); res.json(readCases()); });
app.put("/api/cases", requireAdmin, (req, res) => { const cases = req.body && req.body.cases; if (!Array.isArray(cases)) return res.status(400).json({ ok: false, error: "cases must be an array" }); if (cases.length > 5000) return res.status(413).json({ ok: false, error: "Too many cases" }); writeJson(CASES_DB, cases); res.json({ ok: true, count: cases.length, cases }); });

// Owner-uploaded LED display media. Set DATA_DIR to a Render persistent disk mount (e.g. /var/data).
app.post("/api/display-media", requireAdmin, express.raw({ type: () => true, limit: "30mb" }), (req, res) => {
  const mime = String(req.headers["content-type"] || "").split(";")[0].trim().toLowerCase();
  const allowed = {
    "video/mp4": { ext: ".mp4", type: "video", max: 30 * 1024 * 1024 },
    "video/webm": { ext: ".webm", type: "video", max: 30 * 1024 * 1024 },
    "image/jpeg": { ext: ".jpg", type: "image", max: 5 * 1024 * 1024 },
    "image/png": { ext: ".png", type: "image", max: 5 * 1024 * 1024 },
    "image/webp": { ext: ".webp", type: "image", max: 5 * 1024 * 1024 }
  };
  const rule = allowed[mime];
  if (!rule) return res.status(415).json({ ok: false, error: "Only MP4/WebM video and JPG/PNG/WebP images are supported." });
  if (!Buffer.isBuffer(req.body) || !req.body.length) return res.status(400).json({ ok: false, error: "No media file was received." });
  if (req.body.length > rule.max) return res.status(413).json({ ok: false, error: rule.type === "video" ? "Video must be 30 MB or smaller." : "Each photo must be 5 MB or smaller." });
  const crypto = require("crypto");
  const fileName = "led-" + Date.now() + "-" + crypto.randomBytes(6).toString("hex") + rule.ext;
  try {
    fs.mkdirSync(MEDIA_DIR, { recursive: true });
    fs.writeFileSync(path.join(MEDIA_DIR, fileName), req.body);
    res.setHeader("Cache-Control", "no-store");
    res.status(201).json({
      ok: true,
      type: rule.type,
      name: String(req.query.name || fileName).slice(0, 160),
      url: (String(req.get("x-forwarded-proto") || req.protocol).split(",")[0].trim() === "https" ? "https" : "http") + "://" + req.get("host") + "/media/" + fileName,
      persistentStorage: Boolean(process.env.DATA_DIR)
    });
  } catch (error) {
    res.status(500).json({ ok: false, error: "Could not save uploaded media." });
  }
});

const DISPLAY_SETTINGS_DB = path.join(DATA_DIR, "display-settings.json");
function readDisplaySettings() { try { const v = JSON.parse(fs.readFileSync(DISPLAY_SETTINGS_DB, "utf8")); return v && typeof v === "object" && !Array.isArray(v) ? v : {}; } catch { return {}; } }
app.get("/api/display-settings", (req, res) => { res.setHeader("Cache-Control", "no-store"); res.json({ ...readDisplaySettings(), persistentStorage: Boolean(process.env.DATA_DIR) }); });
app.put("/api/display-settings", requireAdmin, (req, res) => {
  const v = req.body;
  if (!v || typeof v !== "object" || Array.isArray(v)) return res.status(400).json({ ok: false, error: "Display settings must be an object" });
  const videoUrl = String(v.videoUrl || "").trim();
  const imageUrl = String(v.imageUrl || "").trim();
  if (videoUrl && !/^https:\/\//i.test(videoUrl)) return res.status(400).json({ ok: false, error: "Video URL must use HTTPS" });
  if (imageUrl && !/^https:\/\//i.test(imageUrl)) return res.status(400).json({ ok: false, error: "Image URL must use HTTPS" });
  const rawItems = Array.isArray(v.mediaItems) ? v.mediaItems : [];
  if (rawItems.length > 6) return res.status(413).json({ ok: false, error: "Maximum 6 display media items are allowed." });
  const mediaItems = rawItems.map(item => {
    const itemUrl = String(item?.url || "").trim();
    const type = item?.type === "video" ? "video" : "image";
    if (!/^https:\/\//i.test(itemUrl)) throw new Error("Every uploaded media URL must use HTTPS.");
    return { type, url: itemUrl.slice(0, 2000), name: String(item?.name || "").slice(0, 160) };
  });
  if (mediaItems.filter(x => x.type === "video").length > 1) return res.status(400).json({ ok: false, error: "Only one LED video can be active at a time." });
  const requestedType = String(v.mediaType || "");
  const mediaType = ["theme", "video", "images", "image"].includes(requestedType) ? requestedType : (videoUrl ? "video" : imageUrl ? "image" : "theme");
  if (mediaType === "video" && !mediaItems.some(x => x.type === "video") && !videoUrl) return res.status(400).json({ ok: false, error: "Upload an MP4 video or provide a hosted HTTPS video URL." });
  if ((mediaType === "images" || mediaType === "image") && !mediaItems.some(x => x.type === "image") && !imageUrl) return res.status(400).json({ ok: false, error: "Upload at least one display photo or provide a hosted HTTPS image URL." });
  const clean = {
    enabled: v.enabled !== false,
    mode: v.mode === "manual" ? "manual" : "auto",
    theme: String(v.theme || "everyday").slice(0,40),
    title: String(v.title || "MeenaMa Delivery").slice(0,120),
    subtitle: String(v.subtitle || "").slice(0,240),
    mediaType,
    mediaItems,
    videoUrl: videoUrl.slice(0,2000),
    imageUrl: imageUrl.slice(0,2000),
    updatedAt: new Date().toISOString()
  };
  writeJson(DISPLAY_SETTINGS_DB, clean);
  res.setHeader("Cache-Control", "no-store");
  res.json({ ok: true, settings: clean });
});

const DELIVERY_DB = path.join(DATA_DIR, "delivery-status.json");
function readDeliveryStatus() {
  try { return JSON.parse(fs.readFileSync(DELIVERY_DB, "utf8")); }
  catch { return { deliveryBoys: [] }; }
}
function saveDeliveryStatus(data) {
  writeJson(DELIVERY_DB, data);
}
app.get("/api/delivery-status", (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  res.json(readDeliveryStatus());
});
app.patch("/api/delivery-status/:mobile", (req, res) => {
  const mobile = String(req.params.mobile || "").replace(/\D/g, "").slice(-10);
  if (!/^\d{10}$/.test(mobile)) return res.status(400).json({ ok: false, error: "Valid 10-digit mobile required" });
  const current = readDeliveryStatus();
  const list = Array.isArray(current.deliveryBoys) ? current.deliveryBoys : [];
  const incoming = req.body && typeof req.body === "object" ? req.body : {};
  const prior = list.find(x => String(x.mobile || "").replace(/\D/g, "").slice(-10) === mobile) || {};
  const entry = { ...prior, ...incoming, mobile, updatedAt: new Date().toISOString() };
  const next = list.filter(x => String(x.mobile || "").replace(/\D/g, "").slice(-10) !== mobile);
  next.push(entry);
  saveDeliveryStatus({ deliveryBoys: next });
  res.setHeader("Cache-Control", "no-store");
  res.json({ ok: true, deliveryBoy: entry });
});
app.put("/api/delivery-status", requireAdmin, (req, res) => {
  if (!req.body || !Array.isArray(req.body.deliveryBoys)) {
    return res.status(400).json({ error: "deliveryBoys must be an array" });
  }
  saveDeliveryStatus(req.body);
  res.json({ ok: true, count: req.body.deliveryBoys.length });
});

const OFFERS_DB = path.join(DATA_DIR, "offers.json");
function readOffers() { try { const value = JSON.parse(fs.readFileSync(OFFERS_DB, "utf8")); return Array.isArray(value) ? value : []; } catch { return []; } }
function saveOffers(offers) { writeJson(OFFERS_DB, offers); }
app.get("/api/offers", (req, res) => { res.setHeader("Cache-Control", "no-store"); res.json(readOffers()); });
app.put("/api/offers", requireAdmin, (req, res) => {
  if (!req.body || !Array.isArray(req.body.offers)) return res.status(400).json({ ok: false, error: "offers must be an array" });
  const offers = req.body.offers.map((o, i) => ({ id: String(o.id || ("OFF" + Date.now() + i)), title: String(o.title || "").trim().slice(0,100), description: String(o.description || "").trim().slice(0,240), oldPrice: o.oldPrice === "" || o.oldPrice == null ? "" : String(o.oldPrice).slice(0,20), newPrice: o.newPrice === "" || o.newPrice == null ? "" : String(o.newPrice).slice(0,20), image: String(o.image || "").trim().slice(0,1200000), badge: String(o.badge || "OFFER").trim().slice(0,30), active: o.active !== false, startsAt: o.startsAt ? new Date(o.startsAt).toISOString() : null, endsAt: o.endsAt ? new Date(o.endsAt).toISOString() : null, updatedAt: new Date().toISOString() })).filter(o => o.title);
  saveOffers(offers); res.json({ ok: true, count: offers.length, offers });
});
// Shared customer product ratings and reviews.
const REVIEWS_DB = path.join(DATA_DIR, "product-reviews.json");
const crypto = require("crypto");
function readReviews() {
  try { const v = JSON.parse(fs.readFileSync(REVIEWS_DB, "utf8")); return Array.isArray(v) ? v : []; }
  catch { return []; }
}
function reviewSummary(reviews) {
  const groups = new Map();
  for (const r of reviews) {
    const id = String(r.productId);
    const g = groups.get(id) || { productId: id, totalRating: 0, count: 0 };
    g.totalRating += Number(r.rating) || 0;
    g.count += 1;
    groups.set(id, g);
  }
  return Array.from(groups.values()).map(g => ({
    productId: g.productId,
    rating: Math.round((g.totalRating / Math.max(1, g.count)) * 10) / 10,
    reviews: g.count
  }));
}
app.get("/api/reviews/summary", (req, res) => {
  const summaries = reviewSummary(readReviews());
  res.setHeader("Cache-Control", "no-store");
  res.json({ ok: true, summaries });
});
app.get("/api/reviews", (req, res) => {
  const all = readReviews();
  const productId = String(req.query.productId || "").trim();
  const selected = productId ? all.filter(r => String(r.productId) === productId) : all;
  const safe = selected.slice(-500).reverse().map(({ id, productId, customerName, rating, comment, createdAt, updatedAt }) => ({
    id, productId, customerName, rating, comment, createdAt, updatedAt
  }));
  res.setHeader("Cache-Control", "no-store");
  res.json({ ok: true, reviews: safe });
});
app.post("/api/reviews", (req, res) => {
  const body = req.body && typeof req.body === "object" ? req.body : {};
  const productId = String(body.productId || "").trim().slice(0, 100);
  const customerName = String(body.customerName || "").trim().replace(/\s+/g, " ").slice(0, 50);
  const phone = String(body.customerPhone || "").replace(/\D/g, "").slice(-15);
  const rating = Number(body.rating);
  const comment = String(body.comment || "").trim().slice(0, 500);
  if (!productId) return res.status(400).json({ ok: false, error: "Product not found." });
  if (!customerName) return res.status(400).json({ ok: false, error: "Please enter your name in Profile first." });
  if (!/^\d{10,15}$/.test(phone)) return res.status(400).json({ ok: false, error: "Please enter a valid mobile number in Profile first." });
  if (!Number.isInteger(rating) || rating < 1 || rating > 5) return res.status(400).json({ ok: false, error: "Choose a rating from 1 to 5 stars." });
  if (!comment) return res.status(400).json({ ok: false, error: "Please write a short review." });
  const reviews = readReviews();
  const reviewerKey = crypto.createHash("sha256").update(productId + ":" + phone).digest("hex");
  const existing = reviews.find(r => r.reviewerKey === reviewerKey);
  const now = new Date().toISOString();
  if (existing) {
    existing.customerName = customerName;
    existing.rating = rating;
    existing.comment = comment;
    existing.updatedAt = now;
  } else {
    if (reviews.length >= 100000) return res.status(507).json({ ok: false, error: "Review storage is full." });
    reviews.push({
      id: "REV" + Date.now().toString(36) + crypto.randomBytes(4).toString("hex"),
      productId, reviewerKey, customerName, rating, comment, createdAt: now, updatedAt: now
    });
  }
  writeJson(REVIEWS_DB, reviews);
  const summary = reviewSummary(reviews).find(x => x.productId === productId) || { productId, rating: 0, reviews: 0 };
  res.setHeader("Cache-Control", "no-store");
  res.status(existing ? 200 : 201).json({ ok: true, updated: Boolean(existing), summary });
});

app.get("/api/orders", requireAdmin, (req, res) => {
  res.json(readOrders());
});

app.post("/api/orders", (req, res) => {
  if (!req.body || typeof req.body !== "object") {
    return res.status(400).json({ error: "Invalid order" });
  }

  const orders = readOrders();
  const order = {
    ...req.body,
    id: req.body.id || Date.now().toString(),
    status: req.body.status || "New Order",
    createdAt: new Date().toISOString()
  };

  orders.push(order);
  saveOrders(orders);

  res.status(201).json({ ok: true, order });
});

app.patch("/api/orders/:id", requireAdmin, (req, res) => {
  const orders = readOrders();
  const index = orders.findIndex(
    order => String(order.id) === String(req.params.id)
  );

  if (index === -1) {
    return res.status(404).json({ error: "Order not found" });
  }

  orders[index] = { ...orders[index], ...req.body };
  saveOrders(orders);

  res.json({ ok: true, order: orders[index] });
});

app.put("/api/orders", requireAdmin, (req, res) => {
  if (!Array.isArray(req.body.orders)) {
    return res.status(400).json({ error: "Orders must be an array" });
  }

  saveOrders(req.body.orders);
  res.json({ ok: true, count: req.body.orders.length });
});

// Explicit app routes so Admin and Delivery Boy pages never fall back to customer index.
app.get(["/admin", "/admin/", "/MeenaMa_Owner_Admin.html"], (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  res.sendFile(path.join(__dirname, "MeenaMa_Owner_Admin.html"), err => {
    if (err && !res.headersSent) res.status(404).send("Admin file missing from deployment. Please check repository root.");
  });
});
app.get(["/delivery", "/delivery/", "/delivery.html", "/MeenaMa_Delivery_Boy_App.html"], (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  res.sendFile(path.join(__dirname, "MeenaMa_Delivery_Boy_App.html"), err => {
    if (err && !res.headersSent) res.status(404).send("Green Delivery Boy file missing from deployment.");
  });
});

app.get("*", (req, res, next) => {
  if (req.path.startsWith("/api/")) {
    return next();
  }

  res.sendFile(path.join(__dirname, "index.html"), err => {
    if (err && !res.headersSent) {
      res.status(404).send("MeenaMa page not found");
    }
  });
});

app.listen(PORT, () => {
  console.log(`MeenaMa API running on port ${PORT}`);
});
