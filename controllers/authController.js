const crypto = require("crypto");
const { promisify } = require("util");
const jwt = require("jsonwebtoken");
const catchAsync = require("../utils/catchAsync");
const AppError = require("../utils/AppError");
const User = require("../models/userModel");
const config = require("../config");
const Email = require("../utils/email");

const signToken = (id) => {
  return jwt.sign({ id }, config.jwtSecret, {
    expiresIn: config.jwtExpiresIn,
  });
};

const createSendTokenRedirect = (user, res, redirectPath = "/") => {
  const token = signToken(user._id);
  const cookieOption = {
    expires: new Date(Date.now() + config.jwtCookieExpiresIn * 60 * 60 * 1000),
    httpOnly: true,
    secure: false,
    sameSite: "lax",
  };

  if (config.env === "production") cookieOption.secure = true;

  res.cookie("jwt", token, cookieOption);

  res.status(200).json({
    status: "success",
    token,
    data: { user },
  });
};
exports.signup = catchAsync(async (req, res, next) => {
  const validAccessLevels = ["fullAccess", "readOnly", "restricted"];
  const requestedAccessLevel = req.body.accessLevel;
  const accessLevel = validAccessLevels.includes(requestedAccessLevel)
    ? requestedAccessLevel
    : "readOnly";

  const newUser = await User.create({
    firstName: req.body.firstName,
    lastName: req.body.lastName,
    email: req.body.email,
    password: req.body.password,
    passwordConfirm: req.body.passwordConfirm,
    role: req.body.role || "securityAnalyst",
    accessLevel,
  });

  const token = signToken(newUser._id);
  const baseUrl = process.env.FRONTEND_URL || "http://127.0.0.1:3000";
  const url = `${baseUrl}/account?token=${token}`;

  try {
    await new Email(newUser, url).sendWelcome();
  } catch (err) {
    console.log(
      "⚠️ Email failed to send in signup, but user was created in DB",
    );
  }

  res.status(201).json({
    status: "success",
    data: {
      user: newUser,
    },
  });
});

exports.login = catchAsync(async (req, res, next) => {
  const { email, password } = req.body;
  
  if (!email || !password) {
    return next(new AppError("Please provide email and password", 400));
  }
  
  const user = await User.findOne({ email }).select("+password");
  
  if (!user || !(await user.correctPassword(password, user.password))) {
    return next(new AppError("Incorrect email or password", 401));
  }

  user.lastLogin = new Date();
  await user.save({ validateBeforeSave: false });

  createSendTokenRedirect(user, res, "/");
});
exports.logout = (req, res) => {
  res.cookie("jwt", "loggedout", {
    expires: new Date(Date.now()), // تنتهي فوراً الآن
    httpOnly: true,
    path: "/", // تأكد إنها نفس المسار عشان تمسح الكوكي القديمة صح
  });

  res.redirect("/login");
};
exports.verifyTokenFromQuery = catchAsync(async (req, res, next) => {
  if (req.query.token) {
    const decoded = await promisify(jwt.verify)(
      req.query.token,
      config.jwtSecret,
    );
    res.cookie("jwt", req.query.token, {
      expires: new Date(
        Date.now() + config.jwtCookieExpiresIn * 60 * 60 * 1000,
      ),
      httpOnly: true,
      secure: false,
      sameSite: "lax",
    });
    return res.redirect("/account");
  }
  next();
});
exports.protect = catchAsync(async (req, res, next) => {
  let token;
  if (
    req.headers.authorization &&
    req.headers.authorization.startsWith("Bearer")
  ) {
    token = req.headers.authorization.split(" ")[1];
  } else if (req.cookies.jwt) {
    token = req.cookies.jwt;
  }
  if (!token) {
    return next(
      new AppError("You are not logged in! Please log in to get access.", 401),
    );
  }
  const decoded = await promisify(jwt.verify)(token, config.jwtSecret);
  const currentUser = await User.findById(decoded.id);
  if (!currentUser) {
    return next(
      new AppError(
        "The user belonging to this token does no longer exist.",
        401,
      ),
    );
  }
  if (await currentUser.changedPasswordAfter(decoded.iat)) {
    return next(
      new AppError("User recently changed password! Please log in again.", 401),
    );
  }
  req.user = currentUser;
  res.locals.user = currentUser;
  next();
});
exports.isLoggedIn = async (req, res, next) => {
  if (req.cookies.jwt) {
    try {
      const decoded = await promisify(jwt.verify)(
        req.cookies.jwt,
        config.jwtSecret,
      );
      const currentUser = await User.findById(decoded.id);
      if (!currentUser) {
        return next();
      }
      if (await currentUser.changedPasswordAfter(decoded.iat)) {
        return next();
      }
      res.locals.user = currentUser;
      return next();
    } catch (err) {
      return next();
    }
  }
  next();
};
exports.restrictTo = (...roles) => {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) {
      return next(
        new AppError("You do not have permission to perform this action", 403),
      );
    }
    next();
  };
};
exports.forgotPassword = catchAsync(async (req, res, next) => {
  // 1) Get user based on posted email
  const user = await User.findOne({ email: req.body.email });
  if (!user) {
    return next(new AppError("There is no user with email address", 404));
  }
  //2) Generate the random reset token
  const recentlyCreatedToken = await user.createPasswordResetToken();
  await user.save({ validateBeforeSave: false });
  //3) send it to user email
  try {
    const baseUrl = process.env.FRONTEND_URL || "http://127.0.0.1:3000";
    const resetUrl = `${req.protocol}://${req.get('host')}/resetPassword/${recentlyCreatedToken}`;

    await new Email(user, resetUrl).sendPasswordReset();
    res.status(200).json({
      status: "success",
      message: "Token sent to email",
    });
  } catch (err) {
    user.passwordResetToken = undefined;
    user.passwordResetExpires = undefined;
    await user.save({ validateBeforeSave: false });
    return next(
      new AppError(
        "There was an error sending the email. Try again later",
        500,
      ),
    );
  }
});
exports.resetPassword = catchAsync(async (req, res, next) => {
  const hashedToken = crypto
    .createHash("sha256")
    .update(req.params.token)
    .digest("hex");
  const user = await User.findOne({
    passwordResetToken: hashedToken,
    passwordResetExpires: { $gt: Date.now() },
  });
  if (!user) {
    return next(new AppError("Token is invalid or has expired", 400));
  }
  user.password = req.body.password;
  user.passwordConfirm = req.body.passwordConfirm;
  user.passwordResetToken = undefined;
  user.passwordResetExpires = undefined;
  await user.save();
  createSendTokenRedirect(user, res, "/");
});
exports.updatePassword = catchAsync(async (req, res, next) => {
  const user = await User.findById(req.user.id).select("+password");
  if (!(await user.correctPassword(req.body.passwordCurrent, user.password))) {
    return next(new AppError("Your current password is wrong.", 401));
  }
  user.password = req.body.password;
  user.passwordConfirm = req.body.passwordConfirm;
  await user.save();
  createSendTokenRedirect(user, res, "/");
});
