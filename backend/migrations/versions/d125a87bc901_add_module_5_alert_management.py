"""Add persisted Module 5 alerts, preferences, incident notes, and delivery queue."""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "d125a87bc901"
down_revision: Union[str, Sequence[str], None] = "c4e18a7d2b91"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("users", sa.Column("phone_number", sa.String(20), nullable=True))
    op.add_column("users", sa.Column("alert_channel", sa.String(10), server_default="EMAIL", nullable=False))
    op.add_column("users", sa.Column("alerts_enabled", sa.Boolean(), server_default=sa.true(), nullable=False))
    op.create_check_constraint("check_user_alert_channel", "users", "alert_channel IN ('EMAIL', 'SMS')")
    op.create_table(
        "security_alerts",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("title", sa.String(180), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("risk_score", sa.Integer(), nullable=False),
        sa.Column("priority", sa.String(10), nullable=False),
        sa.Column("source_ip", sa.String(45)),
        sa.Column("destination_ip", sa.String(45)),
        sa.Column("source_port", sa.Integer()),
        sa.Column("destination_port", sa.Integer()),
        sa.Column("protocol", sa.String(64)),
        sa.Column("packet_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("total_bytes", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("evidence", sa.JSON()),
        sa.Column("status", sa.String(20), nullable=False, server_default="OPEN"),
        sa.Column("occurrence_count", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("notification_generation", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_by_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.UniqueConstraint("fingerprint", name="uq_security_alert_fingerprint"),
        sa.CheckConstraint("risk_score BETWEEN 0 AND 100", name="check_alert_risk_score"),
        sa.CheckConstraint("status IN ('OPEN', 'IN_PROGRESS', 'COMPLETED')", name="check_alert_status"),
        sa.CheckConstraint("priority IN ('LOW', 'MEDIUM', 'HIGH')", name="check_alert_priority"),
    )
    op.create_index("ix_security_alerts_status", "security_alerts", ["status"])
    op.create_table(
        "alert_incident_notes",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("alert_id", sa.Integer(), sa.ForeignKey("security_alerts.id", ondelete="CASCADE"), nullable=False),
        sa.Column("author_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("note", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_alert_incident_notes_alert_id", "alert_incident_notes", ["alert_id"])
    op.create_table(
        "alert_notifications",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("alert_id", sa.Integer(), sa.ForeignKey("security_alerts.id", ondelete="CASCADE"), nullable=False),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("generation", sa.Integer(), nullable=False),
        sa.Column("channel", sa.String(10), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="PENDING"),
        sa.Column("attempt_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("sent_at", sa.DateTime(timezone=True)),
        sa.Column("last_error", sa.String(240)),
        sa.UniqueConstraint("alert_id", "user_id", "generation", name="uq_alert_notification_generation"),
    )
    op.create_index("ix_alert_notifications_alert_id", "alert_notifications", ["alert_id"])
    op.create_index("ix_alert_notifications_user_id", "alert_notifications", ["user_id"])
    op.create_index("ix_alert_notifications_status", "alert_notifications", ["status"])


def downgrade() -> None:
    op.drop_table("alert_notifications")
    op.drop_table("alert_incident_notes")
    op.drop_table("security_alerts")
    op.drop_constraint("check_user_alert_channel", "users", type_="check")
    op.drop_column("users", "alerts_enabled")
    op.drop_column("users", "alert_channel")
    op.drop_column("users", "phone_number")
