# MCP Setup — HackerOne + Bugcrowd

Este workspace ahora tiene configurados dos servidores MCP en `.mcp.json`:

| Servidor | Propósito | Tipo |
|---|---|---|
| `hackerone` | Acceso de solo lectura a programas, reportes, assets, bounties de HackerOne | Command (npm) + OAuth |
| `bugcrowd` | Stream SSE de submissions, engagements, briefs de Bugcrowd AI Connect | URL (SSE) + Basic Auth |

---

## 1. HackerOne MCP

### Requisitos previos
- Cuenta de HackerOne con acceso a programas
- OAuth client ID válido para el tipo de cliente (CLI vs Desktop/Web — no son intercambiables)

### Pasos

1. **Obtén tu OAuth client ID** desde la configuración de tu organización en HackerOne.
   - Para **CLI** (este workspace usa Claude Code / Pi): usa el client_id de CLI.
   - Para **Desktop/Web**: usa `kvb8pI7eB_bqFRGCFdgfSZZ6S2rb8ZYn6YpOwlm9x2Y`.

2. **Configura las variables de entorno** (nunca las copies en texto plano al repo):

```bash
cp config/mcp.env.example config/mcp.env
# edita config/mcp.env con tus valores reales
export HACKERONE_CLIENT_ID="tu_client_id_de_cli"
export HACKERONE_CLIENT_SECRET="tu_client_secret"
```

3. **Instala el servidor MCP** (el `.mcp.json` ya lo referencia via npx):

```bash
npx -y @hackerone/mcp-server
```

4. **Autentícate**: ejecuta el flujo OAuth en el navegador cuando el cliente MCP lo solicite. El token se guarda localmente.

5. **Verifica**: dentro de una sesión de Pi/Claude Code, lista los servidores MCP activos y confirma que `hackerone` aparece con sus tools (`get_current_user`, `list_programs`, `list_assets`, `search_reports`, `get_report`, etc.).

### Notas del cliente_id (desde los docs de HackerOne)
- Desktop / Code Desktop app / web: `kvb8pI7eB_bqFRGCFdgfSZZ6S2rb8ZYn6YpOwlm9x2Y`
- CLI: client_id distinto (obténlo de tu org en HackerOne)
- Codex: client_id distinto
- **No son intercambiables** — usar el wrong client_id falla en el redirect de OAuth.

---

## 2. Bugcrowd AI Connect MCP

### Requisitos previos
- Cuenta de Bugcrowd con un Security Program
- AI Connect habilitado en el programa
- API Key y API Secret generados

### Pasos

1. **Habilita AI Connect** en Bugcrowd:
   - Inicia sesión en https://tracker.bugcrowd.com
   - Abre tu Security Program → Program Settings → Integrations
   - Selecciona **AI Connect** y actívalo

2. **Genera credenciales de API**:
   - Profile Icon → API Credentials → Create New Credentials
   - App Name: ejemplo `AI Connect - Hunter Workspace`
   - Copia inmediatamente **API Key** y **API Secret** (se muestran una sola vez)

3. **Configura las variables de entorno**:

```bash
export BUGCRWD_API_CREDENTIALS="$(printf '%s:%s' 'TU_API_KEY' 'TU_API_SECRET' | base64)"
```

   El `.mcp.json` usa Basic Auth con esa cadena codificada en base64 (`user:pass`).

4. **Verifica**: confirma que `bugcrowd` aparece como servidor MCP activo y puedes consultar submissions, engagements y briefs.

### Endpoint
- URL del servidor: `https://stream.bugcrowd.com/mcp`
- Protocolo: MCP sobre SSE (Server-Sent Events)
- Auth: Basic (API Key = usuario, API Secret = contraseña) o Bearer token según el cliente

---

## 3. Verificación rápida

Desde una sesión de Pi en este workspace:

```bash
# Lista servidores MCP configurados
/mcp

# Prueba una consulta a HackerOne
"Lista mis programas de HackerOne"

# Prueba una consulta a Bugcrowd
"Muestra las submissions nuevas de Bugcrowd"
```

---

## 4. Seguridad

- ❌ **Nunca** commits API keys, client secrets o tokens en el repo.
- ✅ Usa variables de entorno o un `.env` local (no versionado).
- ✅ Ambas integraciones son de solo lectura — no modifican datos en las plataformas.

---

### Referencias
- HackerOne MCP: https://docs.hackerone.com/en/articles/16069077-hackerone-mcp-server-setup-tool-reference
- Bugcrowd AI Connect: https://docs.bugcrowd.com/customers/ai-capabilities/ai-connect/
