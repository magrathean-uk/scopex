"use strict";

// Uses the helpers of shared.js, which the page loads first.
async function showProviders() {
  say("status", "Loading sign-in options...");
  let providers;
  try {
    providers = await (await request("/v1/providers")).json();
  } catch (error) {
    say("status", "Could not load sign-in options. Reload to try again.");
    return;
  }
  byID("providers").replaceChildren();
  for (const name of providers) {
    const row = document.createElement("li");
    const link = document.createElement("a");
    link.href = "/v1/login/" + encodeURIComponent(name);
    link.textContent = name;
    row.append(link);
    byID("providers").append(row);
  }
  say("status", providers.length === 0 ? "No sign-in option is configured." : "");
}

showProviders();
