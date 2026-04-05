const express = require("express");
const viewController = require("../controllers/viewController");
const authController = require("../controllers/authController");

const router = express.Router();

// All view routes use isLoggedIn so res.locals.user is set for nav/templates

router.get("/", authController.isLoggedIn, viewController.getLanding);
router.get("/login", authController.isLoggedIn, viewController.getLogin);
router.get(
  "/dashboard",
  authController.isLoggedIn,
  authController.protect,
  viewController.getDashboard,
);
router.get(
  "/attack-history",
  authController.isLoggedIn,
  authController.protect,
  viewController.getAttackHistory,
);
router.get(
  "/real-time-alerts",
  authController.isLoggedIn,
  authController.protect,
  viewController.getRealTimeAlerts,
);
router.get(
  "/attack-details/:id",
  authController.isLoggedIn,
  authController.protect,
  viewController.getAttackDetails,
);
router.get(
  "/admin/requests",
  authController.isLoggedIn,
  authController.protect,
  authController.restrictTo("admin"),
  viewController.getAdminInvites,
);
router.get(
  "/pending-invitations",
  authController.isLoggedIn,
  authController.protect,
  authController.restrictTo("admin"),
  viewController.getAdminInvites,
);
router.get(
  "/account",
  authController.verifyTokenFromQuery, // ✅ هيشوف لو فيه token في URL
  authController.protect, // ✅ بعدين يتأكد إنه logged in
  viewController.getAccount,
);
router.get("/resetLink", authController.isLoggedIn, viewController.getForgotPasswordForm);
router.get("/resetPassword/:token", viewController.getResetPasswordForm);
router.get(
  "/manage-users",
  authController.isLoggedIn,
  authController.protect,
  (req, res, next) => {
    if (!req.user || req.user.role !== "admin") {
      return res.redirect("/dashboard");
    }
    next();
  },
  viewController.getManageUsers,
);


module.exports = router;
