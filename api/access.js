
const crypto = require("crypto");
const supabase = require("../database");

function sign(value) {
  return crypto
    .createHmac("sha256", process.env.SESSION_SECRET)
    .update(value)
    .digest("hex");
}

function safeEqual(a, b) {
  const first = Buffer.from(a || "");
  const second = Buffer.from(b || "");

  return first.length === second.length &&
    crypto.timingSafeEqual(first, second);
}

module.exports = async (req, res) => {
  if (req.method !== "GET") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  try {
    const cookies = Object.fromEntries(
      (req.headers.cookie || "")
        .split(";")
        .map(item => item.trim().split(/=(.*)/s).slice(0, 2))
        .filter(item => item.length === 2)
    );

    const sessionCookie = cookies.calamity_session || "";
    const parts = sessionCookie.split(".");

    if (parts.length !== 3) {
      return res.status(401).json({ authenticated: false, access: false });
    }

    const [discordId, expires, signature] = parts;
    const session = `${discordId}.${expires}`;

    if (
      !discordId ||
      !expires ||
      Number(expires) <= Math.floor(Date.now() / 1000) ||
      !safeEqual(sign(session), signature)
    ) {
      return res.status(401).json({ authenticated: false, access: false });
    }

    const { data, error } = await supabase
      .from("access_grants")
      .select("expires_at, revoked")
      .eq("discord_user_id", discordId)
      .maybeSingle();

    if (error) {
      console.error("Access check error:", error.message);
      return res.status(500).json({ error: "Access check failed" });
    }

    const hasAccess = Boolean(
      data &&
      !data.revoked &&
      new Date(data.expires_at).getTime() > Date.now()
    );

    return res.status(200).json({
      authenticated: true,
      access: hasAccess
    });

  } catch (error) {
    console.error("Access endpoint error:", error.message);
    return res.status(500).json({ error: "Server error" });
  }
};
