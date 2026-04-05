const nodeMailer = require("nodemailer");
const pug = require("pug");
const htmlToText = require("html-to-text");
const config = require("../config");

module.exports = class Email {
  constructor(user, url, data = {}) {
    this.to = user.email;
    this.firstName = user.firstName ? user.firstName.split(" ")[0] : "Admin";
    this.url = url;
    this.from = `Ai Defense Team <${config.email.user}>`;
    this.data = data;
  }

  newTransport() {
    return nodeMailer.createTransport({
      host: config.email.host,
      port: Number(config.email.port) || 587,
      secure: Number(config.email.port) === 465,
      auth: {
        user: config.email.user,
        pass: config.email.pass,
      },
    });
  }

  async send(template, subject) {
    try {
      const html = pug.renderFile(
        `${__dirname}/../views/email/${template}.pug`,
        {
          firstName: this.firstName,
          url: this.url,
          subject,
          ...this.data,
        },
      );

      const mailOptions = {
        from: this.from,
        to: this.to,
        subject,
        html,
        text: htmlToText.convert(html),
      };

      await this.newTransport().sendMail(mailOptions);
      console.log(`✅ Email sent: ${subject} to ${this.to}`);
    } catch (err) {
      console.error("DEBUG EMAIL ERROR:", err);
      throw err;
    }
  }

  async sendJoinRequestAlert() {
    await this.send(
      "joinRequestAlert",
      "🔔 New Access Request: Action Required",
    );
  }

  async sendInvite() {
    await this.send("invite", "📩 You're Invited to Join Ai Defense system!");
  }

  async sendWelcome() {
    await this.send("welcome", "🎉 Welcome to AI Defense System!");
  }

  async sendAttackAlert(attackDetails) {
    this.data = {
      attackType: attackDetails.type,
      severity: attackDetails.severity,
      sourceIp: attackDetails.sourceIp,
      timestamp: new Date().toLocaleString(),
    };
    await this.send("attackAlert", `🚨 ALERT: ${attackDetails.type} Detected!`);
  }

  async sendPasswordReset() {
    await this.send(
      "passwordReset",
      "Your password reset token (valid for 10 min)",
    );
  }
};
