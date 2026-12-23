"""Initial account, device inventory and saved report schema."""
from alembic import op
import sqlalchemy as sa

revision="0001_initial"
down_revision=None
branch_labels=None
depends_on=None

def upgrade():
    op.create_table("users",
        sa.Column("id",sa.String(36),primary_key=True),
        sa.Column("email",sa.String(254),nullable=False),
        sa.Column("password_hash",sa.String(512),nullable=False),
        sa.Column("display_name",sa.String(100),nullable=False),
        sa.Column("role",sa.String(20),nullable=False,server_default="member"),
        sa.Column("is_active",sa.Boolean(),nullable=False,server_default=sa.true()),
        sa.Column("session_version",sa.Integer(),nullable=False,server_default="0"),
        sa.Column("created_at",sa.DateTime(timezone=True),nullable=False))
    op.create_index("ix_users_email","users",["email"],unique=True)
    op.create_table("devices",
        sa.Column("id",sa.String(36),primary_key=True),
        sa.Column("owner_id",sa.String(36),sa.ForeignKey("users.id",ondelete="CASCADE"),nullable=False),
        sa.Column("name",sa.String(100),nullable=False),
        sa.Column("platform",sa.String(30),nullable=False),
        sa.Column("serial_number",sa.String(512)),
        sa.Column("notes",sa.Text()),
        sa.Column("created_at",sa.DateTime(timezone=True),nullable=False),
        sa.Column("updated_at",sa.DateTime(timezone=True),nullable=False))
    op.create_index("ix_devices_owner_id","devices",["owner_id"])
    op.create_table("saved_reports",
        sa.Column("id",sa.String(36),primary_key=True),
        sa.Column("owner_id",sa.String(36),sa.ForeignKey("users.id",ondelete="CASCADE"),nullable=False),
        sa.Column("title",sa.String(160),nullable=False),
        sa.Column("report_type",sa.String(60),nullable=False),
        sa.Column("payload",sa.Text(),nullable=False),
        sa.Column("created_at",sa.DateTime(timezone=True),nullable=False),
        sa.Column("updated_at",sa.DateTime(timezone=True),nullable=False))
    op.create_index("ix_saved_reports_owner_id","saved_reports",["owner_id"])

def downgrade():
    op.drop_index("ix_saved_reports_owner_id",table_name="saved_reports")
    op.drop_table("saved_reports")
    op.drop_index("ix_devices_owner_id",table_name="devices")
    op.drop_table("devices")
    op.drop_index("ix_users_email",table_name="users")
    op.drop_table("users")
