"use strict";

// The only script of the sign-in page. It does without shared.js, so that the
// page needs one script to work while the server is busy.
async function showProviders() {
  const status = document.getElementById("status");
  const list = document.getElementById("providers");
  let providers;
  try {
    const response = await fetch("/v1/providers");
    if (!response.ok) throw new Error("HTTP " + response.status);
    providers = await response.json();
  } catch (error) {
    status.textContent = "Could not load sign-in options. Reload to try again.";
    return;
  }
  for (const name of providers) {
    const row = document.createElement("li");
    const link = document.createElement("a");
    link.href = "/v1/login/" + encodeURIComponent(name);
    link.textContent = name;
    row.append(link);
    list.append(row);
  }
  status.textContent = providers.length === 0 ? "No sign-in option is configured." : "";
}

showProviders();
