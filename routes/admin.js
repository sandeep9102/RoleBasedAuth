const express = require('express');
const bcrypt = require('bcryptjs');
const User = require('../models/user');
const { 
  authenticate, 
  authorize, 
  authorizeMinRole, 
  sensitiveRateLimit 
} = require('../middleware/auth');

const router = express.Router();

// All routes require authentication and admin role
router.use(authenticate);
router.use(authorizeMinRole(User.ROLES.ADMIN));

// @route   POST /api/v1/admin/users
// @desc    Create a new user (Admin only)
// @access  Private (Admin)
router.post('/users', sensitiveRateLimit, async (req, res) => {
  try {
    const {
      firstName,
      lastName,
      email,
      password,
      role = User.ROLES.USER,
      isActive = true,
      phone,
      dateOfBirth,
      bio
    } = req.body;

    // Validate required fields
    if (!firstName || !lastName || !email || !password) {
      return res.status(400).json({
        success: false,
        message: 'First name, last name, email, and password are required'
      });
    }

    // Check if user already exists
    const existingUser = await User.findOne({ email: email.toLowerCase() });
    if (existingUser) {
      return res.status(400).json({
        success: false,
        message: 'User already exists with this email address'
      });
    }

    // Only super admins can create other super admins
    if (role === User.ROLES.SUPER_ADMIN && req.user.role !== User.ROLES.SUPER_ADMIN) {
      return res.status(403).json({
        success: false,
        message: 'Only super admins can create other super admin accounts'
      });
    }

    // Create user
    const user = new User({
      firstName: firstName.trim(),
      lastName: lastName.trim(),
      email: email.toLowerCase().trim(),
      password,
      role,
      isActive,
      profile: {
        phone,
        dateOfBirth,
        bio: bio || ''
      },
      metadata: {
        ipAddress: req.ip,
        userAgent: req.get('User-Agent'),
        registrationSource: 'admin_created'
      }
    });

    await user.save();

    // Remove password from response
    const userResponse = user.toObject();
    delete userResponse.password;

    res.status(201).json({
      success: true,
      message: 'User created successfully',
      data: userResponse
    });
  } catch (error) {
    console.error('Admin create user error:', error);
    
    if (error.name === 'ValidationError') {
      const messages = Object.values(error.errors).map(err => err.message);
      return res.status(400).json({
        success: false,
        message: messages.join(', ')
      });
    }

    res.status(500).json({
      success: false,
      message: 'Failed to create user'
    });
  }
});

// @route   PUT /api/v1/admin/users/:id/role
// @desc    Change user role (Admin only)
// @access  Private (Admin)
router.put('/users/:id/role', sensitiveRateLimit, async (req, res) => {
  try {
    const { id } = req.params;
    const { role } = req.body;

    // Validate role
    if (!Object.values(User.ROLES).includes(role)) {
      return res.status(400).json({
        success: false,
        message: 'Invalid role specified'
      });
    }

    // Only super admins can assign super admin role
    if (role === User.ROLES.SUPER_ADMIN && req.user.role !== User.ROLES.SUPER_ADMIN) {
      return res.status(403).json({
        success: false,
        message: 'Only super admins can assign super admin role'
      });
    }

    const user = await User.findById(id);
    
    if (!user) {
      return res.status(404).json({
        success: false,
        message: 'User not found'
      });
    }

    // Prevent self-demotion for super admins
    if (req.user._id.toString() === id && req.user.role === User.ROLES.SUPER_ADMIN && role !== User.ROLES.SUPER_ADMIN) {
      return res.status(400).json({
        success: false,
        message: 'Super admins cannot demote themselves'
      });
    }

    // Prevent non-super-admins from changing super admin roles
    if (user.role === User.ROLES.SUPER_ADMIN && req.user.role !== User.ROLES.SUPER_ADMIN) {
      return res.status(403).json({
        success: false,
        message: 'Only super admins can change super admin roles'
      });
    }

    user.role = role;
    await user.save();

    const userResponse = user.toObject();
    delete userResponse.password;
    delete userResponse.loginAttempts;
    delete userResponse.lockUntil;

    res.json({
      success: true,
      message: `User role updated to ${role}`,
      data: userResponse
    });
  } catch (error) {
    console.error('Change user role error:', error);
    res.status(500).json({
      success: false,
      message: 'Failed to change user role'
    });
  }
});

// @route   PUT /api/v1/admin/users/:id/reset-password
// @desc    Reset user password (Admin only)
// @access  Private (Admin)
router.put('/users/:id/reset-password', sensitiveRateLimit, async (req, res) => {
  try {
    const { id } = req.params;
    const { newPassword } = req.body;

    if (!newPassword) {
      return res.status(400).json({
        success: false,
        message: 'New password is required'
      });
    }

    if (newPassword.length < 8) {
      return res.status(400).json({
        success: false,
        message: 'Password must be at least 8 characters long'
      });
    }

    const user = await User.findById(id);
    
    if (!user) {
      return res.status(404).json({
        success: false,
        message: 'User not found'
      });
    }

    // Prevent password reset for super admins by regular admins
    if (user.role === User.ROLES.SUPER_ADMIN && req.user.role !== User.ROLES.SUPER_ADMIN) {
      return res.status(403).json({
        success: false,
        message: 'Only super admins can reset super admin passwords'
      });
    }

    // Update password (will be hashed by pre-save middleware)
    user.password = newPassword;
    
    // Reset any account locks
    user.loginAttempts = 0;
    user.lockUntil = undefined;
    
    await user.save();

    res.json({
      success: true,
      message: 'Password reset successfully'
    });
  } catch (error) {
    console.error('Reset password error:', error);
    res.status(500).json({
      success: false,
      message: 'Failed to reset password'
    });
  }
});

// @route   PUT /api/v1/admin/users/:id/unlock
// @desc    Unlock user account (Admin only)
// @access  Private (Admin)
router.put('/users/:id/unlock', async (req, res) => {
  try {
    const { id } = req.params;

    const user = await User.findByIdAndUpdate(
      id,
      {
        $unset: { lockUntil: 1, loginAttempts: 1 }
      },
      { new: true }
    ).select('-password -loginAttempts -lockUntil');

    if (!user) {
      return res.status(404).json({
        success: false,
        message: 'User not found'
      });
    }

    res.json({
      success: true,
      message: 'User account unlocked successfully',
      data: user
    });
  } catch (error) {
    console.error('Unlock user error:', error);
    res.status(500).json({
      success: false,
      message: 'Failed to unlock user account'
    });
  }
});

// @route   GET /api/v1/admin/users/locked
// @desc    Get all locked user accounts (Admin only)
// @access  Private (Admin)
router.get('/users/locked', async (req, res) => {
  try {
    const lockedUsers = await User.find({
      lockUntil: { $gt: new Date() }
    }).select('-password');

    res.json({
      success: true,
      message: 'Locked users retrieved successfully',
      data: lockedUsers,
      count: lockedUsers.length
    });
  } catch (error) {
    console.error('Get locked users error:', error);
    res.status(500).json({
      success: false,
      message: 'Failed to retrieve locked users'
    });
  }
});

// @route   GET /api/v1/admin/stats/detailed
// @desc    Get detailed system statistics (Admin only)
// @access  Private (Admin)
router.get('/stats/detailed', async (req, res) => {
  try {
    // Basic counts
    const totalUsers = await User.countDocuments();
    const activeUsers = await User.countDocuments({ isActive: true });
    const inactiveUsers = await User.countDocuments({ isActive: false });
    const lockedUsers = await User.countDocuments({
      lockUntil: { $gt: new Date() }
    });

    // Users by role
    const usersByRole = await User.aggregate([
      {
        $group: {
          _id: '$role',
          count: { $sum: 1 }
        }
      }
    ]);

    // Registration trends (last 12 months)
    const twelveMonthsAgo = new Date();
    twelveMonthsAgo.setMonth(twelveMonthsAgo.getMonth() - 12);

    const registrationTrends = await User.aggregate([
      {
        $match: {
          createdAt: { $gte: twelveMonthsAgo }
        }
      },
      {
        $group: {
          _id: {
            year: { $year: '$createdAt' },
            month: { $month: '$createdAt' }
          },
          count: { $sum: 1 }
        }
      },
      {
        $sort: { '_id.year': 1, '_id.month': 1 }
      }
    ]);

    // Login activity (users who logged in last 30 days)
    const thirtyDaysAgo = new Date();
    thirtyDaysAgo.setDate(thirtyDaysAgo.getDate() - 30);
    const activeInLast30Days = await User.countDocuments({
      lastLogin: { $gte: thirtyDaysAgo }
    });

    // Email verification stats
    const verifiedEmails = await User.countDocuments({ isEmailVerified: true });
    const unverifiedEmails = await User.countDocuments({ isEmailVerified: false });

    res.json({
      success: true,
      data: {
        userCounts: {
          total: totalUsers,
          active: activeUsers,
          inactive: inactiveUsers,
          locked: lockedUsers,
          activeInLast30Days
        },
        emailVerification: {
          verified: verifiedEmails,
          unverified: unverifiedEmails,
          verificationRate: totalUsers > 0 ? ((verifiedEmails / totalUsers) * 100).toFixed(2) : 0
        },
        roleDistribution: usersByRole.reduce((acc, item) => {
          acc[item._id] = item.count;
          return acc;
        }, {}),
        registrationTrends: registrationTrends.map(item => ({
          period: `${item._id.year}-${String(item._id.month).padStart(2, '0')}`,
          count: item.count
        }))
      }
    });
  } catch (error) {
    console.error('Get detailed stats error:', error);
    res.status(500).json({
      success: false,
      message: 'Failed to retrieve detailed statistics'
    });
  }
});

// @route   POST /api/v1/admin/bulk-actions
// @desc    Perform bulk actions on users (Admin only)
// @access  Private (Admin)
router.post('/bulk-actions', sensitiveRateLimit, async (req, res) => {
  try {
    const { action, userIds } = req.body;

    if (!action || !userIds || !Array.isArray(userIds) || userIds.length === 0) {
      return res.status(400).json({
        success: false,
        message: 'Action and user IDs array are required'
      });
    }

    const validActions = ['activate', 'deactivate', 'unlock', 'delete'];
    if (!validActions.includes(action)) {
      return res.status(400).json({
        success: false,
        message: 'Invalid action. Valid actions: ' + validActions.join(', ')
      });
    }

    // Prevent self-targeting in bulk actions
    if (userIds.includes(req.user._id.toString())) {
      return res.status(400).json({
        success: false,
        message: 'You cannot perform bulk actions on your own account'
      });
    }

    let result;
    let message;

    switch (action) {
      case 'activate':
        result = await User.updateMany(
          { _id: { $in: userIds } },
          { 
            isActive: true,
            $unset: { lockUntil: 1, loginAttempts: 1 }
          }
        );
        message = `${result.modifiedCount} users activated successfully`;
        break;

      case 'deactivate':
        result = await User.updateMany(
          { _id: { $in: userIds } },
          { isActive: false }
        );
        message = `${result.modifiedCount} users deactivated successfully`;
        break;

      case 'unlock':
        result = await User.updateMany(
          { _id: { $in: userIds } },
          { $unset: { lockUntil: 1, loginAttempts: 1 } }
        );
        message = `${result.modifiedCount} users unlocked successfully`;
        break;

      case 'delete':
        // Prevent deletion of super admins by regular admins
        if (req.user.role !== User.ROLES.SUPER_ADMIN) {
          const superAdminCount = await User.countDocuments({
            _id: { $in: userIds },
            role: User.ROLES.SUPER_ADMIN
          });
          
          if (superAdminCount > 0) {
            return res.status(403).json({
              success: false,
              message: 'Only super admins can delete super admin accounts'
            });
          }
        }

        result = await User.deleteMany({ _id: { $in: userIds } });
        message = `${result.deletedCount} users deleted successfully`;
        break;
    }

    res.json({
      success: true,
      message,
      affectedCount: result.modifiedCount || result.deletedCount
    });
  } catch (error) {
    console.error('Bulk action error:', error);
    res.status(500).json({
      success: false,
      message: 'Failed to perform bulk action'
    });
  }
});

// @route   GET /api/v1/admin/audit-log
// @desc    Get audit log (Super Admin only)
// @access  Private (Super Admin)
router.get('/audit-log', authorize(User.ROLES.SUPER_ADMIN), async (req, res) => {
  try {
    // This is a placeholder for audit logging functionality
    // In a production system, you would have a separate audit log collection
    // that tracks all admin actions, login attempts, etc.
    
    const {
      page = 1,
      limit = 50,
      action,
      userId,
      startDate,
      endDate
    } = req.query;

    // For now, return recent user activities as a demonstration
    const filter = {};
    
    if (startDate || endDate) {
      filter.createdAt = {};
      if (startDate) filter.createdAt.$gte = new Date(startDate);
      if (endDate) filter.createdAt.$lte = new Date(endDate);
    }

    const skip = (parseInt(page) - 1) * parseInt(limit);

    // Get recent user registrations and updates as audit entries
    const recentActivity = await User.find(filter)
      .select('firstName lastName email role isActive createdAt updatedAt lastLogin')
      .sort({ updatedAt: -1 })
      .skip(skip)
      .limit(parseInt(limit));

    const total = await User.countDocuments(filter);

    // Format as audit entries
    const auditEntries = recentActivity.map(user => ({
      id: user._id,
      action: user.createdAt.getTime() === user.updatedAt.getTime() ? 'USER_REGISTERED' : 'USER_UPDATED',
      userId: user._id,
      userEmail: user.email,
      userName: `${user.firstName} ${user.lastName}`,
      timestamp: user.updatedAt,
      details: {
        role: user.role,
        isActive: user.isActive,
        lastLogin: user.lastLogin
      }
    }));

    res.json({
      success: true,
      data: auditEntries,
      pagination: {
        currentPage: parseInt(page),
        totalPages: Math.ceil(total / parseInt(limit)),
        totalEntries: total,
        hasNextPage: skip + auditEntries.length < total,
        hasPrevPage: parseInt(page) > 1
      }
    });
  } catch (error) {
    console.error('Get audit log error:', error);
    res.status(500).json({
      success: false,
      message: 'Failed to retrieve audit log'
    });
  }
});

module.exports = router;