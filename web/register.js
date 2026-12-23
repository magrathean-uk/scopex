"use strict";

// Uses the helpers of ceremony.js, which the page loads first.
Object.assign(advice, {
  registration_expired: "This registration has ended. Sign in again to start a new one.",
  registration_requires_admin: "A DNS record is missing or different. Publish every record below, wait until it is visible, then try again. An administrator of your organisation can register without it.",
  account_blocked: "An administrator of your organisation has blocked this account.",
  dns_unavailable: "The server could not look up the DNS records. Try again shortly.",
  conflict: "Another organisation has registered one of these domains in the meantime. Sign in again."
});

async function registration() {
  const status = "register-org-status";
  let held;
  try {
    held = await (await request("/v1/login/registration")).json();
  } catch (error) {
    say(status, explain(error, ""));
    return;
  }
  say("register-org-provider", held.provider);
  for (const domain of held.domains) {
    const row = document.createElement("li");
    row.textContent = visible(domain);
    byID("register-org-domains").append(row);
  }
  for (const record of held.dns_records) {
    const row = document.createElement("li");
    row.textContent = visible(record.name) + " TXT " + record.value;
    byID("register-org-records").append(row);
  }
  byID("register-org-proof").hidden = held.idp_admin;
  byID("register-org-box").hidden = false;
  const button = byID("register-org");
  button.disabled = false;
  say(status, "");

  button.addEventListener("click", async () => {
    button.disabled = true;
    say(status, "Registering...");
    try {
      await submit("/v1/login/registration", held.csrf_token, null, "Sign in again: if the registration succeeded, you are signed in directly.");
      location.assign("/login/complete");
    } catch (error) {
      say(status, explain(error, "Nothing was registered."));
      button.disabled = error.code === "registration_expired" || error.code === "conflict";
    }
  });
}

registration();
