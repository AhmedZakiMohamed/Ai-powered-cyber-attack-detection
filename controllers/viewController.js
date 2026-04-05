const catchAsync = require("../utils/catchAsync");
const PendingInvite = require("../models/pendingInvitesModel");
const User = require("../models/userModel");
const NetworkAttack = require("../models/networkAttackModel");

// Landing: landing.pug expects title, user (from res.locals via isLoggedIn)
exports.getLanding = catchAsync(async (req, res) => {
  res.render("landing", { title: "CyberGuard - Request Access" });
});

// Login: Login.pug expects title
exports.getLogin = catchAsync(async (req, res) => {
  res.render("Login", { title: "CyberGuard - Login" });
});
exports.getAccount = (req, res) => {
  res.status(200).render('account', {
    title: 'Your account',
    user: req.user || res.locals.user, // ✅ من protect middleware أو isLoggedIn
  });
};

// Dashboard: Dashboard.pug expects title, user (from res.locals)
// Dashboard
exports.getDashboard = catchAsync(async (req, res) => {
  const attacks = await NetworkAttack.find()
    .sort("-timestamp")
    .limit(100)
    .lean();

  const stats = {
    total: attacks.length,
    breached: attacks.filter(
      (a) => a.status === "new" || a.status === "investigating",
    ).length,
    blocked: attacks.filter((a) => a.status === "blocked").length,
    byType: {},
    bySeverity: { critical: 0, high: 0, medium: 0, low: 0 },
  };

  attacks.forEach((attack) => {
    const type = attack.type || "Unknown";
    stats.byType[type] = (stats.byType[type] || 0) + 1;

    const severity = (attack.severity || "medium").toLowerCase();
    if (stats.bySeverity.hasOwnProperty(severity)) {
      stats.bySeverity[severity]++;
    }
  });

  res.render("Dashboard", {
    title: "CyberGuard - Dashboard",
    stats,
    attacks: attacks.slice(0, 10),
  });
});

// Attack History: Attack History.pug expects title, user (from res.locals)
exports.getAttackHistory = catchAsync(async (req, res) => {
  const attacks = await NetworkAttack.find()
    .sort("-timestamp")
    .limit(500)
    .lean();

  res.render("Attack History", {
    title: "CyberGuard - Attack History",
    attacks,
  });
});
// Real Time Alerts: Real Time Alerts.pug expects title, attacks (from DB: type, sourceIP, severity, status, timestamp, _id)
exports.getRealTimeAlerts = catchAsync(async (req, res) => {
  const attacks = await NetworkAttack.find()
    .sort("-timestamp")
    .limit(100)
    .lean();
  res.render("Real Time Alerts", {
    title: "CyberGuard - Real-time Alerts",
    attacks,
  });
});

// Admin Requests: adminInvites.pug expects title, invites, user (from res.locals)
exports.getAdminInvites = catchAsync(async (req, res) => {
  const invites = await PendingInvite.find().sort("-invitedAt");
  res.render("adminInvites", {
    title: "Admin - Access Requests",
    invites,
  });
});

// Attack Details: Attack Details.pug expects title, attack (from DB: type, sourceIP, severity, status, timestamp, _id)
exports.getAttackDetails = catchAsync(async (req, res) => {
  const attack = await NetworkAttack.findById(req.params.id).lean();
  res.render("attack-details", {
    title: "CyberGuard - attack-details",
    attack,
  });
});
// Manage Users: Manage Users.pug expects title, users (id, firstName, lastName, email, role, access, lastLogin, initials, color)
// Manage Users
exports.getManageUsers = catchAsync(async (req, res) => {
  const colors = ["blue", "green", "purple", "red", "indigo"];
  const docs = await User.find().select("-password").lean();
  const usersForView = docs.map((u, i) => {
    const first = (u.firstName || "").trim();
    const last = (u.lastName || "").trim();
    const initials = (first.charAt(0) + last.charAt(0)).toUpperCase() || "U";
    
    // Role mapping
    const role =
      u.role === "admin"
        ? "Admin"
        : u.role === "securityAnalyst"
          ? "Security Analyst"
          : u.role || "Security Analyst";

    // ✅ FIX: Handle all accessLevel cases correctly
    let access = "Read Only"; // Default
    if (u.accessLevel === "fullAccess") {
      access = "Full Access";
    } else if (u.accessLevel === "restricted") {
      access = "Restricted";
    } else if (u.accessLevel === "readOnly") {
      access = "Read Only";
    }

    return {
      id: u._id.toString(),
      firstName: first || "—",
      lastName: last || "—",
      email: u.email || "—",
      role,
      access,
      lastLogin: u.lastLogin || "—",
      initials,
      color: colors[i % colors.length],
    };
  });

  res.render("Manage Users", {
    title: "CyberGuard - Manage Users",
    users: usersForView,
  });
});
exports.getForgotPasswordForm = (req, res) => {
  res.status(200).render('resetLink', {
    title: 'Forgot Password',
    user: res.locals.user,
  });
};

exports.getResetPasswordForm = (req, res) => {
  res.status(200).render('forgotPass', {
    title: 'Reset Password',
    token: req.params.token,
  });
};


