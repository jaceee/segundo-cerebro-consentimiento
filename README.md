# segundo-cerebro-consentimiento

Página de consentimiento OAuth del MCP de Plataforma del segundo cerebro. Es un solo `index.html` estático (GitHub Pages):
inicia sesión con el usuario de Supabase Auth, muestra qué cliente pide acceso y deja aprobar o rechazar.

Supabase Auth (servidor OAuth) la abre con `?authorization_id=…` (Site URL `https://jaceee.github.io` + Authorization Path
`/segundo-cerebro-consentimiento/`). Solo lleva la URL del proyecto y la clave publicable, que están hechas para ir en el
navegador; no hay secretos. Diseño: spec `mcp-f4-edge`, §5.4.

Antes de publicar un cambio: `just revisar` (necesita Node, npm y red hacia el registro de npm). Comprueba la sintaxis de los scripts,
que cada librería externa lleve versión fija e `integrity` igual a la del paquete de npm, y que no haya claves privadas.
