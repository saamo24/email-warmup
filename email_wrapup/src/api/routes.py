from fastapi import FastAPI, HTTPException, Request, Depends
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from typing import Optional
from src.models.email_event import EmailEvent
from src.services.oauth_handler import OAuthHandler
from src.config import Config
import os
import jwt
from datetime import datetime, timedelta
import base64
import json
from src.services.gmail_auth import GmailAuthService
import aiohttp
from google_auth_oauthlib.flow import Flow

app = FastAPI(title="Email Warmup Service")

# Serve static files
app.mount("/static", StaticFiles(directory="src/static"), name="static")

# Add new environment variables
GMAIL_USER_ID = os.getenv('GMAIL_USER_ID')
GMAIL_TENANT_ID = os.getenv('GMAIL_TENANT_ID')
API_PORT = int(os.getenv('API_PORT', 8000))
BASE_URL = os.getenv('BASE_URL', f'http://localhost:{API_PORT}')

class EmailRequest(BaseModel):
    provider: str
    to_address: str
    subject: str
    body: str

class AuthRequest(BaseModel):
    user_id: str
    tenant_id: str
    password: str

class GmailAuthRequest(BaseModel):
    user_id: str
    tenant_id: str
    password: str

class LinkAccountRequest(BaseModel):
    provider: str

security = HTTPBearer()
SECRET_KEY = os.getenv('SECRET_KEY')
if not SECRET_KEY:
    raise ValueError("SECRET_KEY environment variable is required")

@app.get("/")
async def index():
    return FileResponse("src/static/index.html")

@app.get("/api/debug/redirect-uri")
async def debug_redirect_uri():
    """Debug endpoint to check the redirect URI being used"""
    redirect_uri = f"{BASE_URL}/oauth2callback"
    client_id = os.getenv("GMAIL_CLIENT_ID", "").strip()
    return {
        "redirect_uri": redirect_uri,
        "base_url": BASE_URL,
        "api_port": API_PORT,
        "client_id_configured": bool(client_id),
        "client_id_preview": client_id[:20] + "..." if len(client_id) > 20 else client_id if client_id else "NOT SET",
        "note": "Add this EXACT redirect URI to Google Cloud Console"
    }

@app.get("/api/debug/credentials")
async def debug_credentials(request: Request):
    """Debug endpoint to check stored credentials"""
    try:
        user_id = os.getenv('GMAIL_USER_ID') or GMAIL_USER_ID
        tenant_id = os.getenv('GMAIL_TENANT_ID') or GMAIL_TENANT_ID
        
        async with request.app.state.db.get_connection() as cursor:
            await cursor.execute("""
                SELECT user_id, tenant_id, email, provider, 
                       LEFT(access_token, 20) as access_token_preview,
                       LEFT(refresh_token, 20) as refresh_token_preview,
                       created_at
                FROM credentials
                ORDER BY created_at DESC
                LIMIT 10
            """)
            all_creds = await cursor.fetchall()
            
            await cursor.execute("""
                SELECT email, access_token, refresh_token 
                FROM credentials 
                WHERE provider = 'gmail' 
                AND user_id = %s 
                AND tenant_id = %s
            """, (user_id, tenant_id))
            matching_creds = await cursor.fetchone()
        
        return {
            "searching_with": {
                "user_id": user_id,
                "tenant_id": tenant_id,
                "note": "These values are used to search for credentials"
            },
            "matching_credentials": {
                "found": matching_creds is not None,
                "data": matching_creds if matching_creds else None
            },
            "all_credentials": [
                {
                    "user_id": row[0],
                    "tenant_id": row[1],
                    "email": row[2],
                    "provider": row[3],
                    "access_token_preview": row[4],
                    "refresh_token_preview": row[5],
                    "created_at": str(row[6])
                }
                for row in all_creds
            ],
            "environment_variables": {
                "GMAIL_USER_ID": os.getenv('GMAIL_USER_ID'),
                "GMAIL_TENANT_ID": os.getenv('GMAIL_TENANT_ID'),
                "module_GMAIL_USER_ID": GMAIL_USER_ID,
                "module_GMAIL_TENANT_ID": GMAIL_TENANT_ID
            }
        }
    except Exception as e:
        return {"error": str(e)}

@app.post("/api/send-email")
async def send_email(email_req: EmailRequest, request: Request):
    try:
        # Get user_id and tenant_id - use environment variable or module-level variable
        user_id = (os.getenv('GMAIL_USER_ID') or GMAIL_USER_ID or '').strip()
        tenant_id = (os.getenv('GMAIL_TENANT_ID') or GMAIL_TENANT_ID or '').strip()
        
        if not user_id or not tenant_id:
            raise HTTPException(
                status_code=400,
                detail=f"GMAIL_USER_ID and GMAIL_TENANT_ID must be set. Current values: user_id='{user_id}', tenant_id='{tenant_id}'. Visit /api/debug/credentials for more info."
            )
        
        # Get credentials for the selected provider
        async with request.app.state.db.get_connection() as cursor:
            await cursor.execute("""
                SELECT email, access_token, refresh_token 
                FROM credentials 
                WHERE provider = %s 
                AND user_id = %s 
                AND tenant_id = %s
            """, (
                email_req.provider,
                user_id,
                tenant_id
            ))
            
            creds = await cursor.fetchone()
            if not creds:
                raise HTTPException(
                    status_code=400, 
                    detail=f"No linked {email_req.provider} account found"
                )

            # Create email event with provider and tokens
            event = EmailEvent(
                user_id=user_id,
                tenant_id=tenant_id,
                to_address=email_req.to_address,
                subject=email_req.subject,
                body=email_req.body,
                provider=email_req.provider,
                from_email=creds[0],
                access_token=creds[1],  # Added access_token
                refresh_token=creds[2]   # Added refresh_token
            )

            if await request.app.state.queue.publish(event):
                return {
                    'message': 'Email queued successfully',
                    'event_id': event.event_id
                }
            raise HTTPException(status_code=500, detail="Failed to queue email")

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/auth/validate")
async def validate_credentials(auth_req: AuthRequest):
    # In production, validate against your user database
    # For demo, we'll accept any credentials
    if not SECRET_KEY:
        raise HTTPException(status_code=500, detail="SECRET_KEY not configured")
    
    token = jwt.encode({
        'user_id': auth_req.user_id,
        'tenant_id': auth_req.tenant_id,
        'exp': datetime.utcnow() + timedelta(hours=24)
    }, SECRET_KEY, algorithm='HS256')
    
    return {'token': token}

@app.get("/api/oauth/callback/{provider}")
async def oauth_callback(
    request: Request,
    provider: str, 
    code: Optional[str] = None, 
    state: Optional[str] = None,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security)
):
    if not code or not state:
        raise HTTPException(status_code=400, detail="Missing parameters")
    
    if not credentials:
        raise HTTPException(status_code=401, detail="Missing authorization credentials")
    
    try:
        # Validate JWT token
        token_data = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=['HS256'])
        
        # Decode state parameter
        state_data = json.loads(base64.b64decode(state))
        if (state_data['user_id'] != token_data['user_id'] or 
            state_data['tenant_id'] != token_data['tenant_id']):
            raise HTTPException(status_code=401, detail="Invalid state parameter")
        
        # Determine redirect URI based on provider
        redirect_uri = f"{BASE_URL}/api/oauth/callback/{provider}"
        
        # Handle OAuth callback
        if provider == 'gmail':
            oauth_credentials = await OAuthHandler.handle_gmail_oauth(code, redirect_uri)
        elif provider == 'outlook':
            oauth_credentials = await OAuthHandler.handle_outlook_oauth(code, redirect_uri)
        else:
            raise HTTPException(status_code=400, detail="Invalid provider")
            
        # Store credentials and initialize quota
        async with request.app.state.db.get_connection() as cursor:
            # Store credentials
            await cursor.execute("""
                INSERT INTO credentials 
                (user_id, tenant_id, email, provider, access_token, refresh_token)
                VALUES (%s, %s, %s, %s, %s, %s)
                ON DUPLICATE KEY UPDATE
                    access_token = VALUES(access_token),
                    refresh_token = VALUES(refresh_token)
            """, (
                state_data['user_id'],
                state_data['tenant_id'],
                oauth_credentials['email'],
                provider,
                oauth_credentials['access_token'],
                oauth_credentials['refresh_token']
            ))
            
            # Initialize quota
            await cursor.execute("""
                INSERT INTO email_quotas 
                (email, daily_quota, warmup_start_date, last_reset_date)
                VALUES (%s, %s, CURRENT_DATE, CURRENT_DATE)
                ON DUPLICATE KEY UPDATE
                    warmup_start_date = CURRENT_DATE,
                    last_reset_date = CURRENT_DATE
            """, (oauth_credentials['email'], Config.INITIAL_QUOTA))
            
        return {'message': 'Account linked successfully'}
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/auth/gmail")
async def gmail_auth(auth_req: GmailAuthRequest, request: Request):
    try:
        gmail_service = GmailAuthService()
        auth_result = await gmail_service.authenticate(
            auth_req.user_id,
            auth_req.tenant_id,
            auth_req.password
        )
        
        async with request.app.state.db.get_connection() as cursor:
            # Store credentials
            await cursor.execute("""
                INSERT INTO credentials 
                (user_id, tenant_id, email, provider, access_token, refresh_token)
                VALUES (%s, %s, %s, %s, %s, %s)
                ON DUPLICATE KEY UPDATE
                    access_token = VALUES(access_token),
                    refresh_token = VALUES(refresh_token)
            """, (
                auth_req.user_id,
                auth_req.tenant_id,
                auth_result['email'],
                auth_result['provider'],
                auth_result['access_token'],
                auth_result['refresh_token']
            ))
            
            # Initialize quota
            await cursor.execute("""
                INSERT INTO email_quotas 
                (email, daily_quota, warmup_start_date, last_reset_date)
                VALUES (%s, %s, CURRENT_DATE, CURRENT_DATE)
                ON DUPLICATE KEY UPDATE
                    warmup_start_date = CURRENT_DATE,
                    last_reset_date = CURRENT_DATE
            """, (auth_result['email'], Config.INITIAL_QUOTA))
            
        return {"message": "Gmail account linked successfully"}
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/auth/link-account")
async def link_account(request: LinkAccountRequest, request_obj: Request):
    try:
        # Validate OAuth credentials
        client_id = os.getenv("GMAIL_CLIENT_ID", "").strip()
        client_secret = os.getenv("GMAIL_CLIENT_SECRET", "").strip()
        
        if not client_id or not client_secret:
            raise HTTPException(
                status_code=400,
                detail=f"GMAIL_CLIENT_ID and GMAIL_CLIENT_SECRET must be set in environment variables. "
                       f"client_id={'SET' if client_id else 'MISSING'}, "
                       f"client_secret={'SET' if client_secret else 'MISSING'}"
            )
        
        redirect_uri = f"{BASE_URL}/oauth2callback"
        
        flow = Flow.from_client_config(
            {
                "web": {
                    "client_id": client_id,
                    "client_secret": client_secret,
                    "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                    "token_uri": "https://oauth2.googleapis.com/token",
                    "redirect_uris": [redirect_uri]
                }
            },
            scopes=[
                'openid',
                'https://www.googleapis.com/auth/gmail.send',
                'https://www.googleapis.com/auth/userinfo.email'
            ]
        )
        
        flow.redirect_uri = redirect_uri
        
        # Use environment variables for state
        user_id = (GMAIL_USER_ID or os.getenv('GMAIL_USER_ID') or '').strip()
        tenant_id = (GMAIL_TENANT_ID or os.getenv('GMAIL_TENANT_ID') or '').strip()
        
        if not user_id or not tenant_id:
            raise HTTPException(
                status_code=400,
                detail=f"GMAIL_USER_ID and GMAIL_TENANT_ID must be set. Current values: user_id='{user_id}', tenant_id='{tenant_id}'"
            )
        
        state = base64.b64encode(json.dumps({
            "user_id": user_id,
            "tenant_id": tenant_id
        }).encode()).decode()
        
        auth_url, _ = flow.authorization_url(
            access_type='offline',
            include_granted_scopes='true',
            prompt='consent',
            state=state
        )
        
        return {"auth_url": auth_url}
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/oauth2callback")
async def gmail_oauth_callback(code: str, state: str, request: Request):
    try:
        # Validate OAuth credentials
        client_id = os.getenv("GMAIL_CLIENT_ID", "").strip()
        client_secret = os.getenv("GMAIL_CLIENT_SECRET", "").strip()
        
        if not client_id or not client_secret:
            raise HTTPException(
                status_code=500,
                detail="GMAIL_CLIENT_ID and GMAIL_CLIENT_SECRET must be set in environment variables"
            )
        
        # Decode state
        state_data = json.loads(base64.b64decode(state))
        
        redirect_uri = f"{BASE_URL}/oauth2callback"
        
        # Create flow instance
        flow = Flow.from_client_config(
            {
                "web": {
                    "client_id": client_id,
                    "client_secret": client_secret,
                    "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                    "token_uri": "https://oauth2.googleapis.com/token",
                    "redirect_uris": [redirect_uri]
                }
            },
            scopes=[
                'openid',
                'https://www.googleapis.com/auth/gmail.send',
                'https://www.googleapis.com/auth/userinfo.email'
            ]
        )
        
        flow.redirect_uri = redirect_uri
        
        # Exchange code for tokens
        flow.fetch_token(code=code)
        credentials = flow.credentials
        
        # Get user email using the credentials
        async with aiohttp.ClientSession() as session:
            async with session.get(
                'https://www.googleapis.com/oauth2/v2/userinfo',
                headers={'Authorization': f'Bearer {credentials.token}'}
            ) as response:
                if response.status != 200:
                    error_text = await response.text()
                    raise HTTPException(
                        status_code=response.status,
                        detail=f"Failed to get user info: {error_text}"
                    )
                user_info = await response.json()

        # Store in database
        async with request.app.state.db.get_connection() as cursor:
            await cursor.execute("""
                INSERT INTO credentials 
                (user_id, tenant_id, email, provider, access_token, refresh_token)
                VALUES (%s, %s, %s, %s, %s, %s)
                ON DUPLICATE KEY UPDATE
                    access_token = VALUES(access_token),
                    refresh_token = VALUES(refresh_token)
            """, (
                state_data['user_id'],
                state_data['tenant_id'],
                user_info['email'],  # Use actual email from Google
                'gmail',
                credentials.token,
                credentials.refresh_token
            ))
            
            # Initialize quota
            await cursor.execute("""
                INSERT INTO email_quotas 
                (email, daily_quota, warmup_start_date, last_reset_date)
                VALUES (%s, %s, CURRENT_DATE, CURRENT_DATE)
                ON DUPLICATE KEY UPDATE
                    warmup_start_date = CURRENT_DATE,
                    last_reset_date = CURRENT_DATE
            """, (user_info['email'], Config.INITIAL_QUOTA))
        
        return FileResponse("src/static/success.html")
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))