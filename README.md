# Deploy FASTKickAI license server to Railway

This repository intentionally does not include the private key or admin token.

1. Connect this repository to a Railway project. Railway detects `requirements.txt` and builds the Python service.
2. Add a persistent Volume mounted at `/data`.
3. In the service's Variables page, set:
   - `FASTKICK_PRIVATE_KEY_B64`: base64 of your private `priv.pem` file
   - `FASTKICK_ADMIN_TOKEN`: a long, random secret generated locally

   Do not commit or share either value. On macOS/Linux, create the base64 value with:

   ```sh
   base64 < /path/to/priv.pem | tr -d '\n'
   ```

   Generate an admin token with:

   ```sh
   python3 -c 'import secrets; print(secrets.token_urlsafe(32))'
   ```

   Paste the outputs directly into Railway Variables, not into chat or source control.

4. In Railway, generate a public domain for the service. Railway provides HTTPS. Open
   `https://YOUR-DOMAIN/?action=info` and confirm it returns JSON.
5. Use the public HTTPS domain as `assets/lic_url.txt`, then rebuild and sign the APK. Key creation is
   `POST /admin/keys` with the admin bearer token.

The store is persisted on the `/data` volume. Back up that volume and retain the private key securely.
