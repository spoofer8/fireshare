"""add oidc_sub to user for Casdoor sign-in

Revision ID: w8r9s0t1u2v3
Revises: v7q8r9s0t1u2
Create Date: 2026-12-11 12:00:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'w8r9s0t1u2v3'
down_revision = 'v7q8r9s0t1u2'
branch_labels = None
depends_on = None


def _columns():
    return [col['name'] for col in sa.inspect(op.get_bind()).get_columns('user')]


def upgrade():
    if 'oidc_sub' not in _columns():
        with op.batch_alter_table('user', schema=None) as batch_op:
            batch_op.add_column(sa.Column('oidc_sub', sa.String(length=255), nullable=True))
        op.create_index('ix_user_oidc_sub', 'user', ['oidc_sub'], unique=True)


def downgrade():
    if 'oidc_sub' in _columns():
        op.drop_index('ix_user_oidc_sub', table_name='user')
        with op.batch_alter_table('user', schema=None) as batch_op:
            batch_op.drop_column('oidc_sub')
