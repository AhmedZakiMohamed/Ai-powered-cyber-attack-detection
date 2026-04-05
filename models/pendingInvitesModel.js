const mongoose = require('mongoose');

const inviteSchema = new mongoose.Schema({
    firstName: {
        type: String,
        required: [true, 'First name is required'],
    },
    lastName: {
        type: String,
        required: [true, 'Last name is required'],
    },
    email: {
        type: String,
        required: [true, 'Email is required'],
        lowercase: true,
        unique: true,
    },
    status: {
        type: String,
        enum: ['pending', 'accepted', 'declined'],
        default: 'pending',
    },
    invitedAt: {
        type: Date,
        default: Date.now,
    },
});

module.exports = mongoose.model('PendingInvite', inviteSchema);