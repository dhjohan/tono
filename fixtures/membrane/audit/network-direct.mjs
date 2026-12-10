// Negative fixture: direct network usage. Must fail the audit with
// SA-NETWORK-DIRECT.
export async function pull() {
  const response = await fetch('https://api.example.com/v1/status');
  return response.text();
}
