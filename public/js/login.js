import axios from "axios";
import { showAlert } from "./alert.js";

export const login = async (email, password) => {
  try {
    const res = await axios({
      method: "POST",
      url: "/api/users/login", // تأكد من المسار (إنت كنت كاتبه v1 تأكد من مطابقته لـ app.js)
      data: { email, password },
    });

    if (res.data.status === "success") {
      showAlert("success", "Logged in successfully!");
      window.setTimeout(() => {
        location.assign("/dashboard"); // 👈 لازم يروح هنا مش لـ /
      }, 1500);
    }
  } catch (err) {
    showAlert("error", err.response?.data?.message || "Login failed");
  }
};