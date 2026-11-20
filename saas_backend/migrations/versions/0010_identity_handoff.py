"""identity handoff: one-time authorization codes; audience-scoped refresh sessions

Revision ID: 0010_identity_handoff
Revises: 0009_link_copy
Create Date: 2026-11-21 04:00:00
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op


revision = '0010_identity_handoff'
down_revision = '0009_link_copy'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('auth_codes',
    sa.Column('id', sa.String(length=36), nullable=False),
    sa.Column('code_hash', sa.String(length=64), nullable=False),
    sa.Column('user_id', sa.Integer(), nullable=False),
    sa.Column('app', sa.String(length=20), nullable=False),
    sa.Column('redirect_uri', sa.String(length=300), nullable=False),
    sa.Column('code_challenge', sa.String(length=128), nullable=False),
    sa.Column('created_at', sa.DateTime(), nullable=False),
    sa.Column('expires_at', sa.DateTime(), nullable=False),
    sa.Column('used_at', sa.DateTime(), nullable=True),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('code_hash')
    )
    with op.batch_alter_table('refresh_tokens', schema=None) as batch_op:
        batch_op.add_column(sa.Column('audience', sa.String(length=20), server_default='app', nullable=False))


def downgrade() -> None:
    with op.batch_alter_table('refresh_tokens', schema=None) as batch_op:
        batch_op.drop_column('audience')
    op.drop_table('auth_codes')
