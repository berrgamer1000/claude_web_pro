export const PRIVILEGIADOS = new Set([
  "role", "roles", "isadmin", "is_admin", "isstaff", "is_staff", "issuperuser", "is_superuser", "is_exempt", "isexempt",
  "saldo", "balance", "credits", "creditos", "plano", "plan", "permissions", "permissoes", "scopes",
  "userid", "user_id", "usuario_id", "ownerid", "owner_id", "tenantid", "tenant_id", "clienteid", "cliente_id",
  "emailverified", "email_verified", "verified", "verificado", "twofactorenabled", "two_factor_enabled",
  "password", "passwordhash", "password_hash", "senha", "senha_hash", "hash", "twofactorsecret", "two_factor_secret", "totp_secret",
  "id", "criado_em", "createdat", "created_at", "versao", "version",
]);

export const SENSIVEIS = new Set([
  "password", "passwordhash", "password_hash", "senha", "senha_hash", "hash", "salt", "pepper",
  "twofactorsecret", "two_factor_secret", "totp_secret", "totpsecret", "otp_secret", "secret", "segredo", "segredo_cifrado",
  "backup_codes", "backupcodes", "codigos_backup", "refresh_token", "token_hash", "reset_token", "api_key", "apikey",
]);

const norm = (k) => String(k).toLowerCase();

export class CamposInvalidos extends Error {
  constructor(extras) { super("Campos não permitidos."); this.name = "CamposInvalidos"; this.extras = extras; }
}

export function extrair(corpo, permitidos, { estrito = false, permitirPrivilegiados = false } = {}) {
  if (!Array.isArray(permitidos) || permitidos.length === 0) throw new Error("allowlist de campos vazia");
  if (!permitirPrivilegiados) {
    const ruins = permitidos.filter((c) => PRIVILEGIADOS.has(norm(c)));
    if (ruins.length) throw new Error("campo privilegiado na allowlist de edição: " + ruins.join(", "));
  }
  if (corpo === null || typeof corpo !== "object" || Array.isArray(corpo)) return null;
  const ok = new Set(permitidos);
  const extras = Object.keys(corpo).filter((k) => !ok.has(k));
  if (estrito && extras.length) throw new CamposInvalidos(extras);
  const saida = {};
  for (const c of permitidos) {
    if (Object.prototype.hasOwnProperty.call(corpo, c) && corpo[c] !== undefined) saida[c] = corpo[c];
  }
  return saida;
}

export function inteiro(valor, { min = Number.MIN_SAFE_INTEGER, max = Number.MAX_SAFE_INTEGER } = {}) {
  let n;
  if (typeof valor === "number") n = valor;
  else if (typeof valor === "string" && /^-?(0|[1-9]\d{0,14})$/.test(valor)) n = Number(valor);
  else return null;
  if (!Number.isInteger(n) || !Number.isSafeInteger(n)) return null;
  if (Object.is(n, -0)) n = 0;
  return n >= min && n <= max ? n : null;
}

export function projetar(registro, publicos) {
  if (!registro || typeof registro !== "object") return null;
  const ruins = publicos.filter((c) => SENSIVEIS.has(norm(c)));
  if (ruins.length) throw new Error("campo sensível na projeção pública: " + ruins.join(", "));
  const saida = {};
  for (const c of publicos) if (Object.prototype.hasOwnProperty.call(registro, c)) saida[c] = registro[c];
  return saida;
}

export const projetarLista = (registros, publicos) => registros.map((r) => projetar(r, publicos));
