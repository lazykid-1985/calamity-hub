
const crypto = require("crypto");
const supabase = require("../database");

function sign(value) {
  return crypto
    .createHmac("sha256", process.env.SESSION_SECRET)
    .update(value)
    .digest("hex");
}

function safeEqual(a, b) {
  const x = Buffer.from(a || "");
  const y = Buffer.from(b || "");

  return x.length === y.length &&
    crypto.timingSafeEqual(x, y);
}

module.exports = async (req, res) => {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  try {
    const cookies = Object.fromEntries(
      (req.headers.cookie || "")
        .split(";")
        .map(item => item.trim().split(/=(.*)/s).slice(0, 2))
        .filter(item => item.length === 2)
    );

    const parts = (cookies.calamity_session || "").split(".");
    const userId = parts[0];
    const expires = Number(parts[1]);
    const signature = parts[2];
    const session = `${userId}.${expires}`;

    if (
      !userId ||
      !signature ||
      !Number.isFinite(expires) ||
      expires <= Math.floor(Date.now() / 1000) ||
      !safeEqual(sign(session), signature)
    ) {
      return res.status(401).json({
        error: "Please log in with Discord first."
      });
    }

    const code = String(req.body?.code || "")
      .trim()
      .toUpperCase();

    if (!/^CAL-[A-F0-9]{24}$/.test(code)) {
      return res.status(400).json({
        error: "Invalid access code format."
      });
    }

    const codeHash = crypto
      .createHash("sha256")
      .update(code)
      .digest("hex");

    const { data: record, error } = await supabase
      .from("access_codes")
      .select("id, discord_user_id, expires_at, revoked, used_at")
      .eq("code_hash", codeHash)
      .maybeSingle();

    if (error) {
      console.error("Code lookup failed:", error.message);
      return res.status(500).json({
        error: "Verification service unavailable."
      });
    }

    if (
      !record ||
      record.discord_user_id !== userId ||
      record.revoked ||
      record.used_at ||
      !record.expires_at ||
      new Date(record.expires_at).getTime() <= Date.now()
    ) {
      return res.status(403).json({
        error: "This code is invalid, expired, already used, or belongs to another Discord account."
      });
    }

    const { data: updated, error: updateError } = await supabase
      .from("access_codes")
      .update({ used_at: new Date().toISOString() })
      .eq("id", record.id)
      .is("used_at", null)
      .eq("revoked", false)
      .select("id")
      .maybeSingle();

    if (updateError) {
      console.error("Code redemption failed:", updateError.message);
      return res.status(500).json({
        error: "Could not redeem this code."
      });
    }

    if (!updated) {
      return res.status(403).json({
        error: "This code has already been used."
      });
    }

    return res.status(200).json({
      success: true,
      message: "Access code verified successfully!"
    });

  } catch (error) {
    console.error("Verification error:", error.message);
    return res.status(500).json({
      error: "Something went wrong."
    });
  }
};
