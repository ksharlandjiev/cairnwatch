// Shared helpers for the connector examples. No dependencies, no network.
// A value is expired when its valid_until is before the as-of date. A value with no valid_until is "not known", never
// "does not expire", and is kept. Expired values are never sent anywhere.
export const today = () => new Date().toISOString().slice(0, 10);
export const isDate = (s) => typeof s === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(s) && new Date(`${s}T00:00:00Z`).toISOString().slice(0, 10) === s;
export const stixDate = (iso) => (typeof iso === 'string' ? iso.slice(0, 10) : null);
export const expiredOn = (validUntil, asOf) => Boolean(validUntil) && validUntil < asOf;
// IP addresses are never recorded in Cairnwatch. A connector refuses to send a payload that contains one.
const IPV4 = /(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])/;
const IPV6 = /(?<![\w:])(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}(?![\w:])/i;
export function assertNoIp(text, what) {
  if (IPV4.test(text) || IPV6.test(text)) throw new Error(`refusing to use ${what}: it contains an IP address`);
}
