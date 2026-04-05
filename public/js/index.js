import { login } from "./login.js";
import { showAlert } from "./alert.js";
import { updateSettings } from "./updateSettings.js";
import { sendRestLink } from './sendRestLink.js';
import { resetPassword } from './formForgotPass.js';
// تأكد إن الـ Selector بيختار الـ ID اللي في الـ Pug صح
const loginForm = document.getElementById("login-form");
const userDataForm = document.querySelector(".form-user-data");
const userPasswordForm = document.querySelector(".form-user-password");
const forgotPasswordForm = document.querySelector("#resetForm");
const resetPasswordForm = document.querySelector("#passwordForm");

if (loginForm) {
  loginForm.addEventListener("submit", (e) => {
    e.preventDefault();
    console.log("🔵 Login form submitted");

    const email = document.getElementById("email").value;
    const password = document.getElementById("password").value;

    login(email, password);
  });
}
if (userDataForm) {
  userDataForm.addEventListener("submit", (e) => {
    e.preventDefault();

    console.log("🔵 Form submitted!");

    const form = new FormData();

    // 1. سحب القيم من الصفحة
    const fullNameValue = document.getElementById("name").value;
    const emailValue = document.getElementById("email").value;
    const photoFile = document.getElementById("photo").files[0];

    // 2. تقسيم الاسم لـ First و Last
    const nameParts = fullNameValue.trim().split(" ");
    const firstName = nameParts[0];
    const lastName = nameParts.slice(1).join(" ") || "";

    // 3. الطباعة للتأكد (استخدام الأسامي الصحيحة للمتغيرات)
    console.log("📝 Full Name:", fullNameValue);
    console.log("👤 Split Name:", firstName, lastName);
    console.log("📧 Email:", emailValue);
    console.log("📸 Photo:", photoFile);

    // 4. إضافة البيانات للـ FormData (لازم الأسامي تطابق اللي فوق)
    form.append("firstName", firstName);
    form.append("lastName", lastName);
    form.append("email", emailValue);

    if (photoFile) {
      console.log("✅ Photo attached:", photoFile.name);
      form.append("photo", photoFile);
    } else {
      console.log("⚠️ No photo selected");
    }

    console.log("📤 Calling updateSettings...");
    updateSettings(form, "data");
  });
}
if (userPasswordForm)
  userPasswordForm.addEventListener("submit", async (e) => {
    e.preventDefault();

    const submitBtn = userPasswordForm.querySelector('button[type="submit"]');
    const originalText = submitBtn.textContent;

    submitBtn.textContent = "Updating...";
    submitBtn.disabled = true; // منع الضغط مرتين

    const passwordCurrent = document.getElementById("password-current").value;
    const password = document.getElementById("password").value;
    const passwordConfirm = document.getElementById("password-confirm").value;

    await updateSettings(
      { passwordCurrent, password, passwordConfirm },
      "password",
    );

    // Reset button
    submitBtn.textContent = originalText;
    submitBtn.disabled = false;

    // Clear inputs
    document.getElementById("password-current").value = "";
    document.getElementById("password").value = "";
    document.getElementById("password-confirm").value = "";
  });
if (forgotPasswordForm) {
  forgotPasswordForm.addEventListener("submit", async (e) => {
    e.preventDefault();

    const submitBtn = forgotPasswordForm.querySelector('button[type="submit"]');
    const emailInput = document.getElementById("email");
    const email = emailInput.value.trim();

    // Validate email
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!email || !emailRegex.test(email)) {
      showAlert("error", "Please enter a valid email address");
      emailInput.classList.add("error");
      return;
    }

    // Show loading state
    const originalText = submitBtn.textContent;
    submitBtn.textContent = "Sending...";
    submitBtn.disabled = true;

    console.log("📧 Sending password reset link to:", email);

    // Call the API function
    await sendRestLink(email);

    // Reset button
    submitBtn.textContent = originalText;
    submitBtn.disabled = false;

    // Clear input
    emailInput.value = "";
    emailInput.classList.remove("error");
  });
}
if (resetPasswordForm) {
  resetPasswordForm.addEventListener("submit", async (e) => {
    e.preventDefault();

    const submitBtn = resetPasswordForm.querySelector('button[type="submit"]');
    const passwordInput = document.getElementById("password");
    const passwordConfirmInput = document.getElementById("password-confirm");
    const password = passwordInput.value.trim();
    const passwordConfirm = passwordConfirmInput.value.trim();

    // Validate passwords
    if (password.length < 8) {
      showAlert("error", "Password must be at least 8 characters long");
      passwordInput.classList.add("error");
      return;
    }
    if (password !== passwordConfirm) {
      showAlert("error", "Passwords do not match");
      passwordConfirmInput.classList.add("error");
      return;
    }

    // Show loading state
    const originalText = submitBtn.textContent;
    submitBtn.textContent = "Resetting...";
    submitBtn.disabled = true;

    console.log("🔒 Resetting password");

    const urlParams = new URLSearchParams(window.location.search);
    const token =
      urlParams.get("token") || window.location.pathname.split("/").pop();

    await resetPassword(password, passwordConfirm, token);

    // Reset button
    submitBtn.textContent = originalText;
    submitBtn.disabled = false;

    passwordInput.value = "";
    passwordConfirmInput.value = "";
  });
}
