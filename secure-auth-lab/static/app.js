const $ = id => document.getElementById(id);
async function call(path, body) {
  const options = body ? {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)} : {};
  try {
    const data = await (await fetch(path, options)).json();
    $("out").textContent = data.error || data.message || "Signed in as " + data.username;
  } catch { $("out").textContent = "Server not reachable. Run python app.py"; }
}
const creds = () => ({username: $("username").value, password: $("password").value});
$("register").onclick = () => call("/register", creds());
$("login").onclick = () => call("/login", creds());
$("me").onclick = () => call("/me");
$("logout").onclick = () => call("/logout", {});
