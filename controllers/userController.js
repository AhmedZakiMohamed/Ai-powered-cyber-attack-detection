const catchAsync = require("../utils/catchAsync");
const User = require("../models/userModel");
const AppError = require("../utils/AppError");
const multer = require("multer");
const heicConvert = require("heic-convert");
const sharp = require("sharp");
const Email = require("../utils/email");
const multerStorage = multer.memoryStorage();

const multerFilter = (req, file, cb) => {
  const allowedTypes = [
    "image/jpeg",
    "image/jpg",
    "image/png",
    "image/webp",
    "image/heic",
    "image/heif",
  ];

  if (
    allowedTypes.includes(file.mimetype) ||
    file.mimetype.startsWith("image")
  ) {
    cb(null, true);
  } else {
    cb(new AppError("Not an image! Please upload only images.", 400), false);
  }
};

const upload = multer({
  storage: multerStorage,
  fileFilter: multerFilter,
  limits: {
    fileSize: 10 * 1024 * 1024, // 10MB
  },
});

exports.uploadUserPhoto = upload.single("photo");

// ========================================
// RESIZE USER PHOTO
// ========================================
exports.resizeUserPhoto = catchAsync(async (req, res, next) => {
  if (!req.file) return next();

  req.file.filename = `user-${req.user.id}-${Date.now()}.webp`;

  try {
    let imageBuffer = req.file.buffer;

    // ✅ لو الصورة HEIC / HEIF (من iPhone)
    if (
      req.file.mimetype === "image/heic" ||
      req.file.mimetype === "image/heif"
    ) {
      console.log("🔄 Converting HEIC to WEBP...");

      imageBuffer = await heicConvert({
        buffer: req.file.buffer,
        format: "WEBP",
        quality: 0.85, // ✅ خفضنا من 0.9 لـ 0.85
      });
    }

    // ✅ Resize and convert to WebP
    await sharp(imageBuffer)
      .resize(500, 500)
      .webp({ quality: 85 }) // ✅ خفضنا من 90 لـ 85
      .toFile(`public/img/users/${req.file.filename}`);

    console.log("✅ User photo resized:", req.file.filename);
    next();
  } catch (error) {
    console.error("❌ Error resizing user photo:", error);
    return next(new AppError("Error processing image. Please try again.", 500));
  }
});

exports.createUser = catchAsync(async (req, res, next) => {
  const {
    firstName,
    lastName,
    email,
    password,
    passwordConfirm,
    role,
    accessLevel,
  } = req.body;
  const newUser = await User.create({
    firstName,
    lastName,
    email,
    password,
    passwordConfirm,
    role,
    accessLevel,
  });
  const baseUrl =
    process.env.FRONTEND_URL ||
    (req.protocol && req.get("host")
      ? `${req.protocol}://${req.get("host")}`
      : "http://localhost:3000");
  const loginUrl = `${baseUrl}/login`;
  await new Email(newUser, loginUrl).sendWelcome();
  res.status(201).json({
    status: "success",
    data: {
      user: newUser,
    },
  });
});
exports.getAllUsers = catchAsync(async (req, res, next) => {
  const user = await User.find();
  res.status(200).json({
    status: "success",
    result: user.length,
    data: {
      user,
    },
  });
});
exports.getUser = catchAsync(async (req, res, next) => {
  const user = User.findById(req.params.id);
  if (!user) {
    return next(new AppError("No user found with that ID", 404));
  }
  res.status(200).json({
    status: "success",
    data: {
      user,
    },
  });
});
exports.deleteUser = catchAsync(async (req, res, next) => {
  const user = await User.findByIdAndDelete(req.params.id);
  if (!user) {
    return next(new AppError("No user found with that ID", 404));
  }
  res.status(204).json({
    status: "success",
    data: null,
  });
});
exports.updateUser = catchAsync(async (req, res, next) => {
  const user = await User.findByIdAndUpdate(req.params.id, req.body, {
    new: true,
    runValidators: true,
  });
  if (!user) {
    return next(new AppError("No user found with that ID", 404));
  }
  res.status(200).json({
    status: "success",
    data: {
      user,
    },
  });
});
const filterObj = (obj, ...allowedFields) => {
  const newObj = {};
  Object.keys(obj).forEach((el) => {
    if (allowedFields.includes(el)) newObj[el] = obj[el];
  });
  return newObj;
};
exports.getMe = (req, res, next) => {
  req.params.id = req.user.id;
  next();
};
exports.updateMe = catchAsync(async (req, res, next) => {
  if (req.body.password || req.body.passwordConfirm) {
    return next(
      new AppError(
        "This route is not for password updates. Please use /updateMyPassword.",
        400,
      ),
    );
  }
  const filteredBode = filterObj(req.body, "firstName", "lastName", "email");
  if (req.file) filteredBode.photo = req.file.filename;

  const updatedUser = await User.findByIdAndUpdate(req.user.id, filteredBode, {
    new: true,
    runValidators: true,
  });
  res.status(200).json({
    status: "success",
    data: {
      user: updatedUser,
    },
  });
});
exports.deleteMe = catchAsync(async (req, res, next) => {
  await User.findByIdAndUpdate(req.user.id, { active: false });
  res.status(204).json({
    status: "success",
    data: null,
  });
});
