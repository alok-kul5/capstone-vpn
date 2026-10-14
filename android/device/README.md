# Phone defaults bundled into the APK

- `client.conf`: the server address every phone starts with (`alok.local`, port 5555). It's copied into the app the first time it runs; after sign-in the app adds the tunnel address the Pi gave it.
- The Pi's public key is taken from `../../server.pub` at build time.

Nothing private goes here. Each phone makes its own `client.key` when you sign in.
