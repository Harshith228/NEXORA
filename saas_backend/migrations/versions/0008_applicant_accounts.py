"""self-service applicant accounts: users.email_verified_at

Revision ID: 0008_applicant_accounts
Revises: 0007_access_requests
Create Date: 2026-11-21 01:30:00
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op


revision = '0008_applicant_accounts'
down_revision = '0007_access_requests'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('users', schema=None) as batch_op:
        batch_op.add_column(sa.Column('email_verified_at', sa.DateTime(), nullable=True))
    # existing accounts with an address were provisioned by an administrator / invitation: treat as verified
    op.execute("UPDATE users SET email_verified_at = COALESCE(created_at, CURRENT_TIMESTAMP) WHERE email IS NOT NULL")


def downgrade() -> None:
    with op.batch_alter_table('users', schema=None) as batch_op:
        batch_op.drop_column('email_verified_at')
