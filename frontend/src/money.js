// Every amount an operator reads or types is in Toman. The backend stores whole numbers in the one currency the Owner chose (IRT = Toman,
// IRR = Rial; 1 Toman = 10 Rial), so the conversion happens only here, at the edge: nothing stored is rewritten.
const NUMBER = new Intl.NumberFormat("en-US", { maximumFractionDigits: 1 })

export const toToman = (amount, currency) => (amount === null || amount === undefined || amount === "" ? null : currency === "IRR" ? Number(amount) / 10 : Number(amount))
export const fromToman = (value, currency) => Math.round(currency === "IRR" ? Number(value) * 10 : Number(value))
export const formatToman = (amount, currency) => {
  const toman = toToman(amount, currency)
  return toman === null || Number.isNaN(toman) ? "—" : NUMBER.format(toman)
}
// a number the operator typed, shown the way it will be stored and read back
export const formatTyped = (value) => (value === "" || value === null || value === undefined || Number.isNaN(Number(value)) ? "—" : NUMBER.format(Number(value)))
