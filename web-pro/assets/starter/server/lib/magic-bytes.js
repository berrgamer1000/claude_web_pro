/* ==========================================================
   magic-bytes.js: upload seguro (OWASP A01/A05)
   - Nunca confie no atributo accept do HTML, no Content-Type enviado nem na extensão do nome: tudo isso é controlado pelo cliente.
   - O tipo real vem dos PRIMEIROS BYTES do arquivo (assinatura, "magic bytes").
   - Tamanho máximo, nome aleatório (UUID) e gravação fora de qualquer diretório servido/executável.
   Limites desta checagem: confirma o cabeçalho, não a ausência de payload embutido (um GIF pode conter código depois do cabeçalho).
   Por isso: reencode imagens (ex.: sharp) quando possível, sirva sempre com Content-Disposition/nosniff e nunca execute nem "include" o arquivo.
   ========================================================== */
import { randomUUID } from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";

const ascii = (b, ini, fim) => b.subarray(ini, fim).toString("latin1");

// Allowlist de tipos conhecidos. SVG fica FORA de propósito (pode conter <script>); HTML, PHP, EXE e afins também.
const ASSINATURAS = {
  "image/jpeg": { ext: "jpg", testa: (b) => b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff },
  "image/png": { ext: "png", testa: (b) => b.length >= 8 && b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) },
  "image/gif": { ext: "gif", testa: (b) => b.length >= 6 && ["GIF87a", "GIF89a"].includes(ascii(b, 0, 6)) },
  "image/webp": { ext: "webp", testa: (b) => b.length >= 12 && ascii(b, 0, 4) === "RIFF" && ascii(b, 8, 12) === "WEBP" },
  "application/pdf": { ext: "pdf", testa: (b) => b.length >= 5 && ascii(b, 0, 5) === "%PDF-" },
};

/** @returns {{tipo: string, ext: string} | null}  null = tipo desconhecido ou não permitido (negar) */
export function detectarTipo(buffer, permitidos = ["image/jpeg", "image/png", "image/webp"]) {
  if (!Buffer.isBuffer(buffer) || buffer.length === 0) return null;
  for (const tipo of permitidos) {
    const a = ASSINATURAS[tipo];
    if (a && a.testa(buffer)) return { tipo, ext: a.ext };
  }
  return null;
}

export class UploadInvalido extends Error {
  constructor(codigo, mensagem) { super(mensagem); this.name = "UploadInvalido"; this.codigo = codigo; }
}

/**
 * Valida e grava um upload já lido em memória.
 * @param {Buffer} buffer conteúdo (limite de tamanho também deve existir no parser, ex.: multer limits.fileSize)
 * @param {{diretorio: string, permitidos?: string[], maxBytes: number}} opcoes
 *   diretorio: caminho ABSOLUTO FORA de public/ e de qualquer pasta executável/servida
 * @returns {{id: string, tipo: string, ext: string, bytes: number, arquivo: string}}
 *   id = UUID aleatório (nome do arquivo). O nome original do usuário NUNCA é usado em caminho algum.
 */
export async function salvarUpload(buffer, { diretorio, permitidos, maxBytes }) {
  if (!path.isAbsolute(diretorio)) throw new UploadInvalido("config", "diretório de upload deve ser absoluto");
  if (!Buffer.isBuffer(buffer) || buffer.length === 0) throw new UploadInvalido("vazio", "Arquivo vazio.");
  if (buffer.length > maxBytes) throw new UploadInvalido("tamanho", "Arquivo acima do limite.");
  const detectado = detectarTipo(buffer, permitidos);
  if (!detectado) throw new UploadInvalido("tipo", "Tipo de arquivo não permitido.");

  const id = randomUUID();
  const nome = `${id}.${detectado.ext}`;                        // extensão vem do tipo DETECTADO, não do nome enviado
  const destino = path.resolve(diretorio, nome);
  if (path.dirname(destino) !== path.resolve(diretorio)) throw new UploadInvalido("caminho", "Caminho inválido.");   // defesa extra

  await fs.mkdir(diretorio, { recursive: true, mode: 0o750 });
  await fs.writeFile(destino, buffer, { flag: "wx", mode: 0o640 });   // wx: nunca sobrescreve; 0640: sem permissão de execução
  return { id, tipo: detectado.tipo, ext: detectado.ext, bytes: buffer.length, arquivo: nome };
}
