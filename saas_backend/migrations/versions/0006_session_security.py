"""remember-me sessions: persistence flag, absolute expiry and session metadata on refresh tokens

Revision ID: 0006_session_security
Revises: 0005_onboarding
Create Date: 2026-11-20 23:55:00
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op


revision = '0006_session_security'
down_revision = '0005_onboarding'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('refresh_tokens', schema=None) as batch_op:
        batch_op.add_column(sa.Column('persistent', sa.Boolean(), server_default='0', nullable=False))
        batch_op.add_column(sa.Column('absolute_expires_at', sa.DateTime(), nullable=True))
        batch_op.add_column(sa.Column('session_started_at', sa.DateTime(), nullable=True))
        batch_op.add_column(sa.Column('user_agent', sa.String(length=160), nullable=True))
        batch_op.add_column(sa.Column('client_ip', sa.String(length=45), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('refresh_tokens', schema=None) as batch_op:
        batch_op.drop_column('client_ip')
        batch_op.drop_column('user_agent')
        batch_op.drop_column('session_started_at')
        batch_op.drop_column('absolute_expires_at')
        batch_op.drop_column('persistent')
