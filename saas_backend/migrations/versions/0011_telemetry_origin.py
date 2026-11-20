"""telemetry origin labels: sources.data_origin, collectors.telemetry_mode / last_collection_at (contract 1.2)

Revision ID: 0011_telemetry_origin
Revises: 0010_identity_handoff
Create Date: 2026-11-21 05:00:00
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op


revision = '0011_telemetry_origin'
down_revision = '0010_identity_handoff'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('sources', schema=None) as batch_op:
        batch_op.add_column(sa.Column('data_origin', sa.String(length=12), nullable=True))
    with op.batch_alter_table('collectors', schema=None) as batch_op:
        batch_op.add_column(sa.Column('telemetry_mode', sa.String(length=12), nullable=True))
        batch_op.add_column(sa.Column('last_collection_at', sa.DateTime(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('collectors', schema=None) as batch_op:
        batch_op.drop_column('last_collection_at')
        batch_op.drop_column('telemetry_mode')
    with op.batch_alter_table('sources', schema=None) as batch_op:
        batch_op.drop_column('data_origin')
