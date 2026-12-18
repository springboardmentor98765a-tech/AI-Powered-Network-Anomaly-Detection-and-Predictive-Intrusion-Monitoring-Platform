
from sqlalchemy.orm import Session

from app.alerts.db_models import Incident, IncidentComment
from app.models import User


# ==========================================
# CREATE INCIDENT COMMENT
# ==========================================

def create_incident_comment(
    db: Session,
    incident_id: int,
    user_id: int,
    comment: str
):
    # Check whether incident exists
    incident = db.query(Incident).filter(
        Incident.id == incident_id
    ).first()

    if not incident:
        return None

    # Validate comment
    cleaned_comment = comment.strip()

    if not cleaned_comment:
        raise ValueError("Comment cannot be empty")

    # Create comment
    new_comment = IncidentComment(
        incident_id=incident_id,
        user_id=user_id,
        comment=cleaned_comment
    )

    try:
        db.add(new_comment)
        db.commit()
        db.refresh(new_comment)

        return {
            "id": new_comment.id,
            "incident_id": new_comment.incident_id,
            "user_id": new_comment.user_id,
            "comment": new_comment.comment,
            "user_name": (
                db.query(User.name)
                .filter(User.id == user_id)
                .scalar()
            ),
            "created_at": new_comment.created_at
        }

    except Exception:
        db.rollback()
        raise


# ==========================================
# GET INCIDENT COMMENTS
# ==========================================

def get_incident_comments(
    db: Session,
    incident_id: int
):
    # Check whether incident exists
    incident = db.query(Incident).filter(
        Incident.id == incident_id
    ).first()

    if not incident:
        return None

    # Retrieve comments with author names
    results = (
        db.query(
            IncidentComment,
            User.name
        )
        .outerjoin(
            User,
            IncidentComment.user_id == User.id
        )
        .filter(
            IncidentComment.incident_id == incident_id
        )
        .order_by(
            IncidentComment.created_at.asc()
        )
        .all()
    )

    comments = []

    for comment, user_name in results:
        comments.append({
            "id": comment.id,
            "incident_id": comment.incident_id,
            "user_id": comment.user_id,
            "user_name": user_name or "Unknown User",
            "comment": comment.comment,
            "created_at": comment.created_at
        })

    return comments
