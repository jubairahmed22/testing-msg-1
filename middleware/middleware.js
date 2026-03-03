const axios = require("axios");

let bkashToken = null;
let tokenExpiry = null; // timestamp

class Middleware {
    async bkash_auth(req, res, next) {
        try {
            const now = Date.now();
            // Request new token if not exists or expired
            if (!bkashToken || (tokenExpiry && now >= tokenExpiry)) {
                const { data } = await axios.post(
                    process.env.bkash_grant_token_url,
                    {
                        app_key: process.env.bkash_api_key,
                        app_secret: process.env.bkash_secret_key,
                    },
                    {
                        headers: {
                            "Content-Type": "application/json",
                            "Accept": "application/json",
                            username: process.env.bkash_username,
                            password: process.env.bkash_password,
                        },
                    }
                );

                bkashToken = data.id_token;

                // Token expiry timestamp
                tokenExpiry = now + (data.expires_in || 3600) * 1000;
            }

            // Attach token to request object
            req.bkashToken = bkashToken;

            next();
        } catch (error) {
            return res.status(401).json({ error: error.message });
        }
    }
}

// Export an instance of the class
module.exports = new Middleware();
