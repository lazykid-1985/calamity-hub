
const crypto = require("crypto");

module.exports = (req, res) => {
  if (req.method !== "GET") {
    return res.status(405).send("Method not allowed");
  }

  const clientId = process.env.DISCORD_CLIENT_ID;
  const redirectUri = process.env.DISCORD_REDIRECT_URI;

  if (!clientId || !redirectUri || !process.env.SESSION_SECRET) {
    return res.status(500).send("Login configuration is incomplete.");
  }

  const state = crypto.randomBytes(32).toString("hex");

  const signature = crypto
    .createHmac("sha256", process.env.SESSION_SECRET)
    .update(state)
    .digest("hex");

  res.setHeader("Set-Cookie", [
    `oauth_state=${state}.${signature}; HttpOnly; Secure; SameSite=Lax; Path=/api/auth; Max-Age=600`
  ]);

  const params = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: "code",
    scope: "identify",
    state
  });

  return res.redirect(
    302,
    `https://discord.com/oauth2/authorize?${params.toString()}`
  );
};
