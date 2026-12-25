"""Explicit administrator-verified membership; legacy names are not authority."""
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import Column, Integer, String, ForeignKey, select
from sqlalchemy.exc import IntegrityError
from .database import Base, get_db
from .models import User

class Organization(Base):
    __tablename__ = 'organizations'
    id = Column(Integer, primary_key=True)
    name = Column(String(180), nullable=False, unique=True)
    name_key = Column(String(180), nullable=False, unique=True)

class OrganizationMembership(Base):
    __tablename__ = 'organization_memberships'
    user_id = Column(Integer, ForeignKey('users.id'), primary_key=True)
    organization_id = Column(Integer, ForeignKey('organizations.id'), nullable=False, index=True)
    verified_by = Column(Integer, ForeignKey('users.id'), nullable=False)

class OrganizationCreate(BaseModel):
    name: str = Field(min_length=1, max_length=180)

class MembershipRequest(BaseModel):
    organization_id: int = Field(gt=0)

def build_organization_router(admin):
    r = APIRouter(prefix='/organizations', tags=['Verified Organization Registry'])
    @r.get('')
    def listing(user=Depends(admin), db=Depends(get_db)):
        return [{'id': o.id, 'name': o.name} for o in db.scalars(select(Organization).order_by(Organization.id))]
    @r.post('', status_code=201)
    def create(data: OrganizationCreate, user=Depends(admin), db=Depends(get_db)):
        name = ' '.join(data.name.split())
        key = name.casefold()
        if not name or len(key)>180: raise HTTPException(422, 'Invalid organization name.')
        o = Organization(name=name, name_key=key)
        db.add(o)
        try: db.commit()
        except IntegrityError:
            db.rollback(); raise HTTPException(409, 'Organization already exists.')
        db.refresh(o)
        return {'id': o.id, 'name': o.name}
    @r.get('/memberships')
    def memberships(user=Depends(admin), db=Depends(get_db)):
        return [{'user_id': m.user_id, 'organization_id': m.organization_id, 'verified_by': m.verified_by} for m in db.scalars(select(OrganizationMembership))]
    @r.put('/memberships/{user_id}')
    def assign(user_id: int, data: MembershipRequest, user=Depends(admin), db=Depends(get_db)):
        target = db.scalar(select(User).where(User.id==user_id).with_for_update())
        if target is None or db.get(Organization,data.organization_id) is None: raise HTTPException(404, 'User or organization not found.')
        m = db.get(OrganizationMembership,user_id)
        if m is not None and m.organization_id != data.organization_id: raise HTTPException(409, 'Membership transfer requires a reviewed migration.')
        if m is None:
            db.add(OrganizationMembership(user_id=user_id,organization_id=data.organization_id,verified_by=user.id))
        db.commit()
        return {'user_id':user_id,'organization_id':data.organization_id}
    return r
