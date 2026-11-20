"""organisation access links can be copied again by administrators (token stored encrypted)

Revision ID: 0009_link_copy
Revises: 0008_applicant_accounts
Create Date: 2026-11-21 02:30:00
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op


revision = '0009_link_copy'
down_revision = '0008_applicant_accounts'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('registration_links', schema=None) as batch_op:
        batch_op.add_column(sa.Column('token_encrypted', sa.String(length=400), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('registration_links', schema=None) as batch_op:
        batch_op.drop_column('token_encrypted')
