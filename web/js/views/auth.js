// Authentication screens (v4.0.0): login, register, forgot/reset.

import { platformApi } from "../api.js";
import { clear, h, toast } from "../components.js";
import { bootstrapPlatform, field, textInput } from "../platform.js";
import { navigate } from "../router.js";
import { state } from "../state.js";

function authHeader() {
  // Slim public header (v4.1.0): auth pages render without the
  // dashboard chrome, so they carry their own brand + home link.
  const header = h("div", "pf-auth-header");
  const brand = h("a", "pf-lp-brand");
  brand.href = "#/welcome";
  brand.setAttribute("aria-label", "PromptFirewall home");
  const mark = document.createElement("img");
  mark.src = "/web/assets/logo-icon.svg";
  mark.alt = "";
  mark.width = 34; mark.height = 34;
  const name = h("span", "pf-lp-brand-name");
  name.append(document.createTextNode("Prompt"), h("span", "brand-accent", "Firewall"));
  brand.append(mark, name);
  const home = h("a", "pf-lp-link", "← Back to home");
  home.href = "#/welcome";
  header.append(brand, home);
  return header;
}

function authCard(title, subtitle) {
  const card = h("div", "card pf-auth-card");
  card.append(h("h2", "pf-auth-title", title), h("p", "pf-auth-sub", subtitle));
  return card;
}

function passwordField(id, label, autocomplete) {
  const wrap = h("div", "field");
  const input = textInput(id, { type: "password", autocomplete });
  const labelEl = h("label", "", label);
  labelEl.htmlFor = id;
  const row = h("div", "pf-password-row");
  const toggle = h("button", "btn btn-ghost btn-sm", "Show");
  toggle.type = "button";
  toggle.setAttribute("aria-label", `Show ${label.toLowerCase()}`);
  toggle.addEventListener("click", () => {
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    toggle.textContent = show ? "Hide" : "Show";
  });
  row.append(input, toggle);
  wrap.append(labelEl, row);
  return { wrap, input };
}

function formError(card) {
  const box = h("p", "field-error");
  box.setAttribute("role", "alert");
  box.hidden = true;
  card.append(box);
  return (message) => {
    box.textContent = message || "";
    box.hidden = !message;
  };
}

export function mountLogin() {
  const root = document.getElementById("login-root");
  if (!root) return;
  clear(root);
  if (state.user) {
    navigate("overview");
    return;
  }
  root.append(authHeader());
  const card = authCard("Sign in", "Welcome back to PromptFirewall.");
  const email = textInput("login-email", { type: "email", autocomplete: "email", placeholder: "you@company.com" });
  const password = passwordField("login-password", "Password", "current-password");
  card.append(field("Email", email), password.wrap);
  const showError = formError(card);
  const submit = h("button", "btn btn-primary pf-auth-submit", "Sign in");
  submit.type = "button";
  submit.addEventListener("click", async () => {
    showError("");
    submit.disabled = true;
    try {
      await platformApi.login({ email: email.value, password: password.input.value });
      await bootstrapPlatform();
      toast("Signed in.", "success");
      if (!state.organizations.length) {
        navigate("onboarding");
      } else {
        // Return to the protected page the visitor originally asked
        // for (set by the route guard), else the dashboard.
        const target = state.returnTo || "overview";
        state.returnTo = null;
        navigate(target);
      }
    } catch (error) {
      showError(error.message);
    } finally {
      submit.disabled = false;
    }
  });
  password.input.addEventListener("keydown", (event) => {
    if (event.key === "Enter") submit.click();
  });
  const links = h("div", "pf-auth-links");
  const forgot = h("a", "", "Forgot password?");
  forgot.href = "#/forgot";
  const register = h("a", "", "Create an account");
  register.href = "#/register";
  links.append(forgot, register);
  card.append(submit, links);
  root.append(card);
}

export function mountRegister() {
  const root = document.getElementById("register-root");
  if (!root) return;
  clear(root);
  if (state.user) {
    navigate("overview");
    return;
  }
  root.append(authHeader());
  const card = authCard("Create your account", "Free local workspace. No card required.");
  const name = textInput("reg-name", { autocomplete: "name", placeholder: "Your name" });
  const email = textInput("reg-email", { type: "email", autocomplete: "email", placeholder: "you@company.com" });
  const password = passwordField("reg-password", "Password", "new-password");
  const confirm = passwordField("reg-confirm", "Confirm password", "new-password");
  const termsWrap = h("label", "pf-check");
  const terms = h("input", "");
  terms.type = "checkbox";
  terms.id = "reg-terms";
  const termsText = h("span", "", "I agree to the Terms of Service and Acceptable Use Policy.");
  termsWrap.append(terms, termsText);
  card.append(
    field("Full name", name),
    field("Email", email),
    password.wrap,
    h("p", "field-hint", "At least 10 characters, mixing two of: lowercase, uppercase, digits, symbols."),
    confirm.wrap,
    termsWrap,
  );
  const showError = formError(card);
  const submit = h("button", "btn btn-primary pf-auth-submit", "Create account");
  submit.type = "button";
  submit.addEventListener("click", async () => {
    showError("");
    if (password.input.value !== confirm.input.value) {
      showError("Passwords do not match.");
      return;
    }
    if (!terms.checked) {
      showError("Please accept the Terms of Service and Acceptable Use Policy.");
      return;
    }
    submit.disabled = true;
    try {
      await platformApi.register({
        full_name: name.value, email: email.value, password: password.input.value,
      });
      await bootstrapPlatform();
      toast("Account created. Let's set up your workspace.", "success");
      navigate("onboarding");
    } catch (error) {
      showError(error.message);
    } finally {
      submit.disabled = false;
    }
  });
  const links = h("div", "pf-auth-links");
  const signIn = h("a", "", "Already have an account? Sign in");
  signIn.href = "#/login";
  links.append(signIn);
  card.append(submit, links);
  root.append(card);
}

export function mountForgot() {
  const root = document.getElementById("forgot-root");
  if (!root) return;
  clear(root);
  root.append(authHeader());
  const card = authCard("Reset your password", "We will issue a one-time reset token.");
  const email = textInput("forgot-email", { type: "email", autocomplete: "email" });
  card.append(field("Email", email));
  const showError = formError(card);
  const tokenBox = h("div", "pf-token-box");
  tokenBox.hidden = true;
  const request = h("button", "btn btn-primary pf-auth-submit", "Request reset token");
  request.type = "button";
  let issuedToken = "";
  request.addEventListener("click", async () => {
    showError("");
    request.disabled = true;
    try {
      const data = await platformApi.forgotPassword(email.value);
      if (data.demo_reset_token) {
        issuedToken = data.demo_reset_token;
        clear(tokenBox);
        tokenBox.append(
          h("p", "", "Local demo mode: your reset token (in production this is emailed):"),
          h("code", "mono pf-token", issuedToken),
        );
        tokenBox.hidden = false;
        toast("Reset token issued (demo mode).", "success");
      } else {
        toast("If the account exists, a reset link has been issued.", "success");
      }
    } catch (error) {
      showError(error.message);
    } finally {
      request.disabled = false;
    }
  });
  const tokenInput = textInput("reset-token", { placeholder: "Paste reset token" });
  const newPassword = passwordField("reset-password", "New password", "new-password");
  const reset = h("button", "btn btn-secondary pf-auth-submit", "Set new password");
  reset.type = "button";
  reset.addEventListener("click", async () => {
    showError("");
    reset.disabled = true;
    try {
      await platformApi.resetPassword({
        token: tokenInput.value.trim() || issuedToken,
        new_password: newPassword.input.value,
      });
      toast("Password updated. Sign in with your new password.", "success");
      navigate("login");
    } catch (error) {
      showError(error.message);
    } finally {
      reset.disabled = false;
    }
  });
  const links = h("div", "pf-auth-links");
  const back = h("a", "", "Back to sign in");
  back.href = "#/login";
  links.append(back);
  card.append(request, tokenBox, field("Reset token", tokenInput), newPassword.wrap, reset, links);
  root.append(card);
}
