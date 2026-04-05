const catchAsync = require("../utils/catchAsync");
const User = require("../models/userModel");
const PendingInvite = require("../models/pendingInvitesModel");
const AppError = require("../utils/AppError");
const Email = require("../utils/email");

exports.requestAccess = catchAsync(async (req, res, next) => {
  const { firstName, lastName, email } = req.body;

  const newRequest = await PendingInvite.create({
    firstName,
    lastName,
    email,
    status: "pending",
  });

  const admin = await User.findOne({ role: "admin" });

  if (admin) {
    const dashboardUrl = `${req.protocol}://${req.get("host")}/admin/requests`;

    await new Email(admin, dashboardUrl, newRequest).send(
      "newRequestAlert",
      "New Access Request Pending Approval!",
    );
  }

  res.status(200).json({
    status: "success",
    message: "Your request has been sent to the admin for approval.",
  });
});

exports.getAllInvites = catchAsync(async (req, res, next) => {
  const invites = await PendingInvite.find();
  res.status(200).json({
    status: "success",
    results: invites.length,
    data: {
      invites,
    },
  });
});
exports.acceptInvite = catchAsync(async (req, res, next) => {
  const invite = await PendingInvite.findById(req.params.id);
  if (!invite) {
    return next(new AppError("No invite found with that ID", 404));
  }

  const { firstName, lastName, email } = invite;

  const password = Math.random().toString(36).slice(-8);

  const newUser = await User.create({
    firstName,
    lastName,
    email,
    password,
    passwordConfirm: password, // 👈 مهم جداً
    role: "securityAnalyst",
    accessLevel: "readOnly",
  });

  const url = `${process.env.FRONTEND_URL}/login`;

  await new Email(newUser, url).sendInvite();

  await PendingInvite.findByIdAndDelete(req.params.id);

  res.status(200).json({
    status: "success",
    message: "Invite accepted and user created successfully.",
    data: { user: newUser },
  });
});

exports.rejectInvite = catchAsync(async (req, res, next) => {
  const invite = await PendingInvite.findById(req.params.id);
  if (!invite) {
    return next(new AppError("No invite found with that ID", 404));
  }

  await new Email(invite, "#").send(
    "inviteRejection",
    "Access Request Update: Your Request Was Denied",
  );

  await PendingInvite.findByIdAndDelete(req.params.id);

  res.status(200).json({
    status: "success",
    message: "Invite rejected successfully.",
  });
});
