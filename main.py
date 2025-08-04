from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from typing import Optional
from jose import JWTError, jwt
from datetime import datetime, timedelta

# SECRET and algorithm
SECRET_KEY = "your-secret-key"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

# Fake database
fake_users_db = {
    "ayush": {
        "username": "ayush",
        "password": "test123"  # For demo only; never store plaintext passwords like this
    },
    "sagun": {
        "username": "sagun",
        "password": "sagunsingh"  # For demo only; never store plaintext passwords like this
    }
}

# Creates an app of FastAPI object
app = FastAPI()
security = HTTPBearer()


# ---------- SCHEMAS ----------
# Token: Response model after successful login (JWT and type).
# TokenData: For extracting username from token later.
# User: Response model for /users/me.
# UserIn: Model for login input.

class Token(BaseModel):
    access_token: str
    token_type: str

class TokenData(BaseModel):
    username: Optional[str] = None

class User(BaseModel):
    username: str

class UserIn(BaseModel):
    username: str
    password: str


# ---------- UTILS ----------
# Creates an access token and adds an expiry to the token
def create_access_token(data: dict, expires_delta: timedelta = None):
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=15))
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def verify_user(username: str, password: str):
    user = fake_users_db.get(username)
    if not user or user["password"] != password:
        return None
    return user


# ---------- AUTH ----------
@app.post("/login", response_model=Token)
async def login(user_in: UserIn):
    user = verify_user(user_in.username, user_in.password)
    if not user:
        raise HTTPException(status_code=400, detail="Incorrect username or password")
    
    access_token = create_access_token(data={"sub": user["username"]})
    return {"access_token": access_token, "token_type": "bearer"}


# ---------- PROTECTED ROUTE ----------
@app.get("/users/me", response_model=User)
async def read_users_me(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials

    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Invalid token")
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

    user = fake_users_db.get(username)
    if user is None:
        raise HTTPException(status_code=401, detail="User not found")
    return User(username=username)
