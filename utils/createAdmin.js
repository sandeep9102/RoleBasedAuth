const User = require('../models/user');

const createInitialAdmin = async () => {
  try {
    // Check if any super admin exists
    const superAdminExists = await User.findOne({ role: User.ROLES.SUPER_ADMIN });
    
    if (superAdminExists) {
      console.log('✅ Super admin already exists');
      return;
    }

    // Create initial super admin
    const adminEmail = process.env.ADMIN_EMAIL || 'admin@example.com';
    const adminPassword = process.env.ADMIN_PASSWORD || 'Admin@123456';

    const admin = new User({
      firstName: 'System',
      lastName: 'Administrator',
      email: adminEmail,
      password: adminPassword,
      role: User.ROLES.SUPER_ADMIN,
      isActive: true,
      isEmailVerified: true,
      profile: {
        bio: 'Initial system administrator account'
      },
      metadata: {
        registrationSource: 'system_init'
      }
    });

    await admin.save();
    console.log('✅ Initial super admin created successfully');
    console.log(`📧 Email: ${adminEmail}`);
    console.log(`🔑 Password: ${adminPassword}`);
    console.log('⚠️  Please change the default password after first login!');
  } catch (error) {
    console.error('❌ Error creating initial admin:', error.message);
  }
};

module.exports = createInitialAdmin;