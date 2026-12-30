"use strict";

const fs = require("fs");
const { Pool } = require("pg");

let pool;
let initialized = false;

function localRead(file) {
  try {
    const value = JSON.parse(fs.readFileSync(file, "utf8"));
    return Array.isArray(value) ? value : [];
  } catch {
    return [];
  }
}

async function init(legacyFile) {
  if (!process.env.DATABASE_URL) {
    initialized = true;
    console.warn("DATABASE_URL is not configured; products are using local JSON storage (not durable on Render Free).");
    return;
  }

  pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: { rejectUnauthorized: false },
    max: 5,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 10000
  });

  await pool.query(`
    CREATE TABLE IF NOT EXISTS meenama_product_catalog (
      id SMALLINT PRIMARY KEY CHECK (id = 1),
      products JSONB NOT NULL DEFAULT '[]'::jsonb,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  // One-time safe import: seed the database from products.json only when the
  // database has no catalogue row. Existing database products are never replaced.
  const legacy = localRead(legacyFile);
  await pool.query(
    "INSERT INTO meenama_product_catalog (id, products) VALUES (1, $1::jsonb) ON CONFLICT (id) DO NOTHING",
    [JSON.stringify(legacy)]
  );
  const check = await pool.query("SELECT id FROM meenama_product_catalog WHERE id = 1");
  if (check.rowCount !== 1) throw new Error("Product catalogue row could not be initialized.");
  initialized = true;
  console.log("MeenaMa product catalogue is connected to PostgreSQL.");
}

async function getProducts(legacyFile) {
  if (!initialized) throw new Error("Product storage has not initialized.");
  if (!pool) return localRead(legacyFile);
  const result = await pool.query("SELECT products FROM meenama_product_catalog WHERE id = 1");
  if (!result.rows.length || !Array.isArray(result.rows[0].products)) return [];
  return result.rows[0].products;
}

async function saveProducts(legacyFile, items) {
  if (!initialized) throw new Error("Product storage has not initialized.");
  if (!pool) {
    const temp = legacyFile + ".tmp";
    fs.writeFileSync(temp, JSON.stringify(items, null, 2));
    fs.renameSync(temp, legacyFile);
    return;
  }
  await pool.query(
    "INSERT INTO meenama_product_catalog (id, products, updated_at) VALUES (1, $1::jsonb, NOW()) ON CONFLICT (id) DO UPDATE SET products = EXCLUDED.products, updated_at = NOW()",
    [JSON.stringify(items)]
  );
}

module.exports = { init, getProducts, saveProducts };
