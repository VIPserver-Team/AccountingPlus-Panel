// Lets Node import the panel's own modules in unit checks: the sources import siblings without a file extension (Vite resolves them), Node's ESM loader does not, and `vue` needs a DOM
// (only `ref` is used by the text tables, so a one-line stand-in is enough).
export async function resolve(specifier, context, next) {
  if (specifier === "vue") return { url: "data:text/javascript,export const ref = (value) => ({ value })", shortCircuit: true }
  try { return await next(specifier, context) } catch (error) {
    if (error.code === "ERR_MODULE_NOT_FOUND" && specifier.startsWith(".") && !/\.[a-z]+$/.test(specifier)) return next(specifier + ".js", context)
    throw error
  }
}
