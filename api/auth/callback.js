
const crypto = require("crypto");
const supabase = require("../../database");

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
    return res.status(405).send("Method not allowed");
  }

  const cookies = Object.fromEntries(
    (req.headers.cookie || "")
      .split(";")
      .map(item => item.trim().split(/=(.*)/s).slice(0, 2))
      .filter(item => item.length === 2)
  );

  const stateCookie = cookies.oauth_state || "";
  const [savedState, savedSignature] = stateCookie.split(".");
  const { code, state } = req.query;

  const clearStateCookie =
    "oauth_state=; HttpOnly; Secure; SameSite=Lax; Path=/api/auth; Max-Age=0";

  if (
    !code ||
    !state ||
    !savedState ||
    !savedSignature ||
    !safeEqual(state, savedState) ||
    !safeEqual(sign(savedState), savedSignature)
  ) {
    res.setHeader("Set-Cookie", clearStateCookie);
    return res.status(400).send("Invalid login session. Please try again.");
  }

  try {
    const tokenResponse = await fetch(
      "https://discord.com/api/v10/oauth2/token",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded"
        },
        body: new URLSearchParams({
          client_id: process.env.DISCORD_CLIENT_ID,
          client_secret: process.env.DISCORD_CLIENT_SECRET,
          grant_type: "authorization_code",
          code,
          redirect_uri: process.env.DISCORD_REDIRECT_URI
        })
      }
    );

    if (!tokenResponse.ok) {
      res.setHeader("Set-Cookie", clearStateCookie);
      return res.status(401).send("Discord login failed. Please try again.");
    }

    const tokenData = await tokenResponse.json();

    const userResponse = await fetch(
      "https://discord.com/api/v10/users/@me",
      {
        headers: {
          Authorization: `Bearer ${tokenData.access_token}`
        }
      }
    );

    if (!userResponse.ok) {
      res.setHeader("Set-Cookie", clearStateCookie);
      return res.status(401).send("Could not verify your Discord account.");
    }

    const user = await userResponse.json();

    // Automatically check and redeem an assigned access key.
    const { data: accessGranted, error: accessError } =
      await supabase.rpc("redeem_access_for_discord", {
        p_discord_user_id: user.id
      });

    if (accessError) {
      console.error("Automatic access verification error:", accessError.message);
      res.setHeader("Set-Cookie", clearStateCookie);
      return res.status(500).send("Could not verify access. Please try again.");
    }

    // Create the Discord login session.
    const expires = Math.floor(Date.now() / 1000) + 7 * 24 * 60 * 60;
    const session = `${user.id}.${expires}`;
    const signature = sign(session);

    res.setHeader("Set-Cookie", [
      clearStateCookie,
      `calamity_session=${session}.${signature}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800`
    ]);

    const accessStatus = accessGranted ? "granted" : "needed";

    return res.redirect(
      302,
      `/?login=success&access=${accessStatus}`
    );

  } catch (error) {
    console.error("OAuth callback error:", error.message);
    res.setHeader("Set-Cookie", clearStateCookie);
    return res.status(500).send("Login error. Please try again.");
  }
};
