from fastapi import FastAPI, APIRouter, HTTPException, Depends, UploadFile, File, Form, Query, Header, Response
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from dotenv import load_dotenv
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
import os
import logging
from pathlib import Path
from pydantic import BaseModel, Field, ConfigDict, EmailStr
from typing import List, Optional, Dict, Any
import uuid
from datetime import datetime, timezone, timedelta
import jwt
import bcrypt
import requests
from PIL import Image
import io
import base64
from reportlab.lib.pagesizes import landscape
from reportlab.lib.units import inch
from reportlab.pdfgen import canvas as pdf_canvas
import zipfile
import json
import asyncio

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

# MongoDB connection
mongo_url = os.environ['MONGO_URL']
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ['DB_NAME']]

# JWT Configuration
JWT_SECRET = os.environ.get('JWT_SECRET', 'pixelflow-studio-secret-key-2024')
JWT_ALGORITHM = "HS256"
JWT_EXPIRATION_HOURS = 24

# Object Storage Configuration
STORAGE_URL = "https://integrations.emergentagent.com/objstore/api/v1/storage"
EMERGENT_KEY = os.environ.get("EMERGENT_LLM_KEY")
APP_NAME = "ujjwal-studio"
storage_key = None

# Create the main app
app = FastAPI(title="Ujjwal Studio API")
api_router = APIRouter(prefix="/api")
security = HTTPBearer()

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# ==================== STORAGE FUNCTIONS ====================

def init_storage():
    """Initialize object storage - call once at startup"""
    global storage_key
    if storage_key:
        return storage_key
    try:
        resp = requests.post(f"{STORAGE_URL}/init", json={"emergent_key": EMERGENT_KEY}, timeout=30)
        resp.raise_for_status()
        storage_key = resp.json()["storage_key"]
        logger.info("Object storage initialized successfully")
        return storage_key
    except Exception as e:
        logger.error(f"Storage init failed: {e}")
        return None

def put_object(path: str, data: bytes, content_type: str) -> dict:
    """Upload file to object storage"""
    key = init_storage()
    if not key:
        raise Exception("Storage not initialized")
    resp = requests.put(
        f"{STORAGE_URL}/objects/{path}",
        headers={"X-Storage-Key": key, "Content-Type": content_type},
        data=data, timeout=120
    )
    resp.raise_for_status()
    return resp.json()

def get_object(path: str) -> tuple:
    """Download file from object storage"""
    key = init_storage()
    if not key:
        raise Exception("Storage not initialized")
    resp = requests.get(
        f"{STORAGE_URL}/objects/{path}",
        headers={"X-Storage-Key": key}, timeout=60
    )
    resp.raise_for_status()
    return resp.content, resp.headers.get("Content-Type", "application/octet-stream")

# ==================== PYDANTIC MODELS ====================

class UserCreate(BaseModel):
    email: EmailStr
    password: str
    name: str
    role: str = "designer"  # admin, designer, production

class UserLogin(BaseModel):
    email: EmailStr
    password: str

class UserResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    email: str
    name: str
    role: str
    created_at: str

class TokenResponse(BaseModel):
    token: str
    user: UserResponse

class OrderCreate(BaseModel):
    phone_number: str
    order_id: str
    customer_language: str = "en"
    account: str = "default"

class OrderUpdate(BaseModel):
    order_status: Optional[str] = None
    design_status: Optional[str] = None
    remarks: Optional[str] = None
    product_details: Optional[str] = None
    extra_request: Optional[str] = None
    design_issues: Optional[str] = None
    rto_flag: Optional[bool] = None
    photo_size: Optional[str] = None
    required_images: Optional[int] = None

class OrderResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    phone_number: str
    order_id: str
    first_message_date: str
    last_update_datetime: str
    session_id: str
    total_image_count: int
    active_session: bool
    order_status: str
    account: str
    product_details: Optional[str]
    design_status: str
    remarks: Optional[str]
    drive_folder_link: Optional[str]
    customer_language: str
    rto_flag: bool
    extra_request: Optional[str]
    design_issues: Optional[str]
    pdf_link: Optional[str]
    design_generated_time: Optional[str]
    created_at: str
    updated_at: str
    photo_size: Optional[str]
    required_images: Optional[int]

class ImageResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    order_id: str
    storage_path: str
    original_filename: str
    content_type: str
    size: int
    is_deleted: bool
    created_at: str
    rotation: int
    brightness: float
    crop_data: Optional[Dict]

class WhatsAppMessage(BaseModel):
    phone_number: str
    message: str
    images: List[str] = []  # Base64 encoded images

class LayoutGenerateRequest(BaseModel):
    order_id: str
    photo_size: str  # "3x4", "2x3", "4x6", "passport", "custom"
    custom_width: Optional[float] = None
    custom_height: Optional[float] = None
    image_ids: List[str]  # Selected image IDs

class ImageEditRequest(BaseModel):
    rotation: Optional[int] = None
    brightness: Optional[float] = None
    crop_data: Optional[Dict] = None

# ==================== AUTH FUNCTIONS ====================

def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

def verify_password(password: str, hashed: str) -> bool:
    return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))

def create_token(user_id: str, email: str, role: str) -> str:
    payload = {
        "user_id": user_id,
        "email": email,
        "role": role,
        "exp": datetime.now(timezone.utc) + timedelta(hours=JWT_EXPIRATION_HOURS)
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)

async def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        payload = jwt.decode(credentials.credentials, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        user = await db.users.find_one({"id": payload["user_id"]}, {"_id": 0})
        if not user:
            raise HTTPException(status_code=401, detail="User not found")
        return user
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")

# ==================== AUTH ENDPOINTS ====================

@api_router.post("/auth/register", response_model=TokenResponse)
async def register(user_data: UserCreate):
    existing = await db.users.find_one({"email": user_data.email})
    if existing:
        raise HTTPException(status_code=400, detail="Email already registered")
    
    user_id = str(uuid.uuid4())
    user_doc = {
        "id": user_id,
        "email": user_data.email,
        "password": hash_password(user_data.password),
        "name": user_data.name,
        "role": user_data.role,
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    await db.users.insert_one(user_doc)
    
    token = create_token(user_id, user_data.email, user_data.role)
    return TokenResponse(
        token=token,
        user=UserResponse(
            id=user_id,
            email=user_data.email,
            name=user_data.name,
            role=user_data.role,
            created_at=user_doc["created_at"]
        )
    )

@api_router.post("/auth/login", response_model=TokenResponse)
async def login(credentials: UserLogin):
    user = await db.users.find_one({"email": credentials.email}, {"_id": 0})
    if not user or not verify_password(credentials.password, user["password"]):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    
    token = create_token(user["id"], user["email"], user["role"])
    return TokenResponse(
        token=token,
        user=UserResponse(
            id=user["id"],
            email=user["email"],
            name=user["name"],
            role=user["role"],
            created_at=user["created_at"]
        )
    )

@api_router.get("/auth/me", response_model=UserResponse)
async def get_me(current_user: dict = Depends(get_current_user)):
    return UserResponse(**current_user)

# ==================== WHATSAPP SIMULATOR ====================

async def get_customer_session_number(phone_number: str) -> int:
    """Get the next session number for a customer based on their phone number"""
    # Count existing orders from this phone number
    order_count = await db.orders.count_documents({"phone_number": phone_number})
    return order_count + 1

@api_router.post("/whatsapp/simulate")
async def simulate_whatsapp_message(message: WhatsAppMessage, current_user: dict = Depends(get_current_user)):
    """Simulate receiving a WhatsApp message with images
    
    Automatically:
    - Detects phone number
    - Detects Order ID from message
    - Counts total images
    - Creates database entry
    - Assigns correct session number (S1, S2, S3...) based on customer history
    - Stores images for layout generation
    """
    # Parse order ID from message
    order_id = None
    lines = message.message.split('\n')
    for line in lines:
        if 'order id' in line.lower():
            parts = line.split(':')
            if len(parts) > 1:
                order_id = parts[1].strip()
    
    if not order_id:
        order_id = f"ORD-{str(uuid.uuid4())[:8].upper()}"
    
    # Check if order exists
    existing_order = await db.orders.find_one({"order_id": order_id}, {"_id": 0})
    
    now = datetime.now(timezone.utc).isoformat()
    
    # Get customer session number based on phone number
    # This tracks how many times a customer has placed an order
    session_number = await get_customer_session_number(message.phone_number)
    session_id = f"S{session_number}"
    
    # Determine if this is a new or returning customer
    is_returning_customer = session_number > 1
    
    if existing_order:
        # Update existing order - keep the original session
        await db.orders.update_one(
            {"order_id": order_id},
            {"$set": {
                "last_update_datetime": now,
                "active_session": True
            }}
        )
        db_order_id = existing_order["id"]
        session_id = existing_order["session_id"]  # Keep original session
    else:
        # Create new order with proper session tracking
        db_order_id = str(uuid.uuid4())
        order_doc = {
            "id": db_order_id,
            "phone_number": message.phone_number,
            "order_id": order_id,
            "first_message_date": now,
            "last_update_datetime": now,
            "session_id": session_id,
            "customer_session_number": session_number,  # Numeric session for sorting
            "is_returning_customer": is_returning_customer,
            "total_image_count": 0,
            "active_session": True,
            "order_status": "IMAGES_RECEIVED",
            "account": "default",
            "product_details": None,
            "design_status": "PENDING",
            "remarks": None,
            "drive_folder_link": None,
            "customer_language": "en",
            "rto_flag": False,
            "extra_request": None,
            "design_issues": None,
            "pdf_link": None,
            "design_generated_time": None,
            "created_at": now,
            "updated_at": now,
            "photo_size": None,
            "required_images": None
        }
        await db.orders.insert_one(order_doc)
    
    # Process and store images
    uploaded_images = []
    for idx, img_base64 in enumerate(message.images):
        try:
            # Decode base64 image
            if ',' in img_base64:
                img_data = base64.b64decode(img_base64.split(',')[1])
            else:
                img_data = base64.b64decode(img_base64)
            
            # Determine content type
            content_type = "image/jpeg"
            ext = "jpg"
            if img_base64.startswith('data:image/png'):
                content_type = "image/png"
                ext = "png"
            
            # Upload to storage
            img_id = str(uuid.uuid4())
            storage_path = f"{APP_NAME}/orders/{order_id}/{img_id}.{ext}"
            
            result = put_object(storage_path, img_data, content_type)
            
            # Store in database
            image_doc = {
                "id": img_id,
                "order_id": order_id,
                "storage_path": result["path"],
                "original_filename": f"image_{idx + 1}.{ext}",
                "content_type": content_type,
                "size": result.get("size", len(img_data)),
                "is_deleted": False,
                "created_at": now,
                "rotation": 0,
                "brightness": 1.0,
                "crop_data": None
            }
            await db.images.insert_one(image_doc)
            uploaded_images.append(image_doc)
        except Exception as e:
            logger.error(f"Failed to process image {idx}: {e}")
    
    # Update image count
    total_images = await db.images.count_documents({"order_id": order_id, "is_deleted": False})
    await db.orders.update_one(
        {"order_id": order_id},
        {"$set": {"total_image_count": total_images, "updated_at": now}}
    )
    
    return {
        "success": True,
        "order_id": order_id,
        "phone_number": message.phone_number,
        "session_id": session_id,
        "session_number": session_number if not existing_order else existing_order.get("customer_session_number", 1),
        "is_returning_customer": is_returning_customer if not existing_order else existing_order.get("is_returning_customer", False),
        "images_uploaded": len(uploaded_images),
        "total_images": total_images
    }

# ==================== CHATBOT RULES ====================

class ChatbotRule(BaseModel):
    trigger: str
    response: str
    active: bool = True

class ChatbotRuleResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    trigger: str
    response: str
    active: bool
    created_at: str

@api_router.get("/chatbot/rules", response_model=List[ChatbotRuleResponse])
async def get_chatbot_rules(current_user: dict = Depends(get_current_user)):
    """Get all chatbot rules"""
    rules = await db.chatbot_rules.find({}, {"_id": 0}).to_list(100)
    
    # Add default rules if none exist
    if not rules:
        default_rules = [
            {"id": str(uuid.uuid4()), "trigger": "price", "response": "Please send your Order ID and photos to process your request.", "active": True, "created_at": datetime.now(timezone.utc).isoformat()},
            {"id": str(uuid.uuid4()), "trigger": "hi", "response": "Hello! Welcome to Ujjwal Studio. Please send your Order ID and photos.", "active": True, "created_at": datetime.now(timezone.utc).isoformat()},
            {"id": str(uuid.uuid4()), "trigger": "hello", "response": "Hello! Welcome to Ujjwal Studio. Please send your Order ID and photos.", "active": True, "created_at": datetime.now(timezone.utc).isoformat()},
            {"id": str(uuid.uuid4()), "trigger": "order", "response": "Please share your Order ID in the format 'Order ID: XXXX' along with your photos.", "active": True, "created_at": datetime.now(timezone.utc).isoformat()},
        ]
        for rule in default_rules:
            await db.chatbot_rules.insert_one(rule)
        rules = default_rules
    
    return rules

@api_router.post("/chatbot/rules", response_model=ChatbotRuleResponse)
async def create_chatbot_rule(rule: ChatbotRule, current_user: dict = Depends(get_current_user)):
    """Create a new chatbot rule"""
    rule_doc = {
        "id": str(uuid.uuid4()),
        "trigger": rule.trigger.lower(),
        "response": rule.response,
        "active": rule.active,
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    await db.chatbot_rules.insert_one(rule_doc)
    return rule_doc

@api_router.put("/chatbot/rules/{rule_id}", response_model=ChatbotRuleResponse)
async def update_chatbot_rule(rule_id: str, rule: ChatbotRule, current_user: dict = Depends(get_current_user)):
    """Update a chatbot rule"""
    update_dict = {
        "trigger": rule.trigger.lower(),
        "response": rule.response,
        "active": rule.active
    }
    result = await db.chatbot_rules.update_one({"id": rule_id}, {"$set": update_dict})
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Rule not found")
    
    updated_rule = await db.chatbot_rules.find_one({"id": rule_id}, {"_id": 0})
    return updated_rule

@api_router.delete("/chatbot/rules/{rule_id}")
async def delete_chatbot_rule(rule_id: str, current_user: dict = Depends(get_current_user)):
    """Delete a chatbot rule"""
    result = await db.chatbot_rules.delete_one({"id": rule_id})
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Rule not found")
    return {"success": True}

async def get_chatbot_response(message: str) -> Optional[str]:
    """Get automatic chatbot response based on rules"""
    message_lower = message.lower()
    rules = await db.chatbot_rules.find({"active": True}, {"_id": 0}).to_list(100)
    
    for rule in rules:
        if rule["trigger"].lower() in message_lower:
            return rule["response"]
    
    return None

# ==================== WHATSAPP MESSAGING ====================

class WhatsAppSendMessage(BaseModel):
    phone_number: str
    message: str

class MessageResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    phone_number: str
    type: str  # incoming or outgoing
    content: str
    timestamp: str
    images: int = 0
    order_id: Optional[str] = None
    status: str = "sent"

@api_router.get("/whatsapp/messages/{phone_number}", response_model=List[MessageResponse])
async def get_whatsapp_messages(phone_number: str, current_user: dict = Depends(get_current_user)):
    """Get message history for a phone number"""
    messages = await db.whatsapp_messages.find(
        {"phone_number": phone_number},
        {"_id": 0}
    ).sort("timestamp", 1).to_list(500)
    
    # If no messages, create from orders
    if not messages:
        orders = await db.orders.find(
            {"phone_number": phone_number},
            {"_id": 0}
        ).sort("created_at", 1).to_list(100)
        
        for order in orders:
            msg = {
                "id": f"order-{order['id']}",
                "phone_number": phone_number,
                "type": "incoming",
                "content": f"Order ID: {order['order_id']}\n{order['total_image_count']} Photos",
                "timestamp": order["created_at"],
                "images": order["total_image_count"],
                "order_id": order["order_id"],
                "status": "received"
            }
            messages.append(msg)
    
    return messages

@api_router.post("/whatsapp/send", response_model=MessageResponse)
async def send_whatsapp_message(msg: WhatsAppSendMessage, current_user: dict = Depends(get_current_user)):
    """Send a message (outgoing) - simulated"""
    now = datetime.now(timezone.utc).isoformat()
    
    message_doc = {
        "id": str(uuid.uuid4()),
        "phone_number": msg.phone_number,
        "type": "outgoing",
        "content": msg.message,
        "timestamp": now,
        "images": 0,
        "order_id": None,
        "status": "sent"
    }
    
    await db.whatsapp_messages.insert_one(message_doc)
    
    return message_doc

# ==================== ORDER ENDPOINTS ====================

@api_router.get("/orders", response_model=List[OrderResponse])
async def get_orders(
    phone_number: Optional[str] = None,
    order_id: Optional[str] = None,
    session_id: Optional[str] = None,
    order_status: Optional[str] = None,
    design_status: Optional[str] = None,
    account: Optional[str] = None,
    active_session: Optional[bool] = None,
    skip: int = 0,
    limit: int = 50,
    current_user: dict = Depends(get_current_user)
):
    """Get orders with filters"""
    query = {}
    if phone_number:
        query["phone_number"] = {"$regex": phone_number, "$options": "i"}
    if order_id:
        query["order_id"] = {"$regex": order_id, "$options": "i"}
    if session_id:
        query["session_id"] = {"$regex": session_id, "$options": "i"}
    if order_status:
        query["order_status"] = order_status
    if design_status:
        query["design_status"] = design_status
    if account:
        query["account"] = account
    if active_session is not None:
        query["active_session"] = active_session
    
    orders = await db.orders.find(query, {"_id": 0}).sort("updated_at", -1).skip(skip).limit(limit).to_list(limit)
    return orders

@api_router.get("/orders/{order_id}", response_model=OrderResponse)
async def get_order(order_id: str, current_user: dict = Depends(get_current_user)):
    order = await db.orders.find_one({"order_id": order_id}, {"_id": 0})
    if not order:
        raise HTTPException(status_code=404, detail="Order not found")
    return order

@api_router.patch("/orders/{order_id}", response_model=OrderResponse)
async def update_order(order_id: str, update_data: OrderUpdate, current_user: dict = Depends(get_current_user)):
    update_dict = {k: v for k, v in update_data.model_dump().items() if v is not None}
    update_dict["updated_at"] = datetime.now(timezone.utc).isoformat()
    
    result = await db.orders.update_one({"order_id": order_id}, {"$set": update_dict})
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Order not found")
    
    order = await db.orders.find_one({"order_id": order_id}, {"_id": 0})
    return order

@api_router.get("/orders/stats/summary")
async def get_order_stats(current_user: dict = Depends(get_current_user)):
    """Get order statistics"""
    pipeline = [
        {"$group": {
            "_id": "$order_status",
            "count": {"$sum": 1}
        }}
    ]
    status_counts = await db.orders.aggregate(pipeline).to_list(100)
    
    total_orders = await db.orders.count_documents({})
    today = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    today_orders = await db.orders.count_documents({"created_at": {"$gte": today.isoformat()}})
    
    return {
        "total_orders": total_orders,
        "today_orders": today_orders,
        "status_breakdown": {item["_id"]: item["count"] for item in status_counts}
    }

# ==================== IMAGE ENDPOINTS ====================

@api_router.get("/orders/{order_id}/images", response_model=List[ImageResponse])
async def get_order_images(order_id: str, current_user: dict = Depends(get_current_user)):
    """Get all images for an order"""
    images = await db.images.find(
        {"order_id": order_id, "is_deleted": False},
        {"_id": 0}
    ).to_list(1000)
    return images

@api_router.get("/images/{image_id}/download")
async def download_image(
    image_id: str,
    authorization: str = Header(None),
    auth: str = Query(None)
):
    """Download an image - supports both header and query auth"""
    # Validate auth
    token = None
    if authorization and authorization.startswith("Bearer "):
        token = authorization.split(" ")[1]
    elif auth:
        token = auth
    
    if not token:
        raise HTTPException(status_code=401, detail="Authentication required")
    
    try:
        jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except:
        raise HTTPException(status_code=401, detail="Invalid token")
    
    image = await db.images.find_one({"id": image_id, "is_deleted": False}, {"_id": 0})
    if not image:
        raise HTTPException(status_code=404, detail="Image not found")
    
    try:
        data, content_type = get_object(image["storage_path"])
        
        # Apply transformations if needed
        if image.get("rotation", 0) != 0 or image.get("brightness", 1.0) != 1.0 or image.get("crop_data"):
            img = Image.open(io.BytesIO(data))
            
            # Apply rotation
            if image.get("rotation", 0) != 0:
                img = img.rotate(-image["rotation"], expand=True)
            
            # Apply brightness
            if image.get("brightness", 1.0) != 1.0:
                from PIL import ImageEnhance
                enhancer = ImageEnhance.Brightness(img)
                img = enhancer.enhance(image["brightness"])
            
            # Apply crop
            if image.get("crop_data"):
                crop = image["crop_data"]
                img = img.crop((crop["x"], crop["y"], crop["x"] + crop["width"], crop["y"] + crop["height"]))
            
            # Save to bytes
            output = io.BytesIO()
            img.save(output, format=img.format or "JPEG", quality=95)
            data = output.getvalue()
        
        return Response(content=data, media_type=image.get("content_type", content_type))
    except Exception as e:
        logger.error(f"Failed to download image: {e}")
        raise HTTPException(status_code=500, detail="Failed to download image")

@api_router.patch("/images/{image_id}", response_model=ImageResponse)
async def update_image(image_id: str, edit_data: ImageEditRequest, current_user: dict = Depends(get_current_user)):
    """Update image properties (rotation, brightness, crop)"""
    update_dict = {k: v for k, v in edit_data.model_dump().items() if v is not None}
    
    result = await db.images.update_one({"id": image_id}, {"$set": update_dict})
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Image not found")
    
    image = await db.images.find_one({"id": image_id}, {"_id": 0})
    return image

@api_router.delete("/images/{image_id}")
async def delete_image(image_id: str, current_user: dict = Depends(get_current_user)):
    """Soft delete an image"""
    result = await db.images.update_one(
        {"id": image_id},
        {"$set": {"is_deleted": True}}
    )
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Image not found")
    
    # Update order image count
    image = await db.images.find_one({"id": image_id}, {"_id": 0})
    if image:
        count = await db.images.count_documents({"order_id": image["order_id"], "is_deleted": False})
        await db.orders.update_one(
            {"order_id": image["order_id"]},
            {"$set": {"total_image_count": count, "updated_at": datetime.now(timezone.utc).isoformat()}}
        )
    
    return {"success": True}

@api_router.post("/orders/{order_id}/upload")
async def upload_image(
    order_id: str,
    file: UploadFile = File(...),
    current_user: dict = Depends(get_current_user)
):
    """Upload a new image to an order"""
    order = await db.orders.find_one({"order_id": order_id}, {"_id": 0})
    if not order:
        raise HTTPException(status_code=404, detail="Order not found")
    
    # Read file
    data = await file.read()
    
    # Determine extension
    ext = file.filename.split(".")[-1] if "." in file.filename else "jpg"
    content_type = file.content_type or "image/jpeg"
    
    # Upload to storage
    img_id = str(uuid.uuid4())
    storage_path = f"{APP_NAME}/orders/{order_id}/{img_id}.{ext}"
    
    result = put_object(storage_path, data, content_type)
    
    # Store in database
    now = datetime.now(timezone.utc).isoformat()
    image_doc = {
        "id": img_id,
        "order_id": order_id,
        "storage_path": result["path"],
        "original_filename": file.filename,
        "content_type": content_type,
        "size": result.get("size", len(data)),
        "is_deleted": False,
        "created_at": now,
        "rotation": 0,
        "brightness": 1.0,
        "crop_data": None
    }
    await db.images.insert_one(image_doc)
    
    # Update order image count
    count = await db.images.count_documents({"order_id": order_id, "is_deleted": False})
    await db.orders.update_one(
        {"order_id": order_id},
        {"$set": {"total_image_count": count, "updated_at": now}}
    )
    
    return ImageResponse(**image_doc)

# ==================== LAYOUT GENERATOR ====================

# Photo size configurations (in inches)
PHOTO_SIZES = {
    "3x4": {"width": 3, "height": 4},
    "2x3": {"width": 2, "height": 3},
    "4x6": {"width": 4, "height": 6},
    "passport": {"width": 2, "height": 2},
}

# Sheet size
SHEET_WIDTH = 18  # inches
SHEET_HEIGHT = 12  # inches
DPI = 300
SPACING = 0.1  # inches between photos
MARGIN = 0.25  # inches margin

@api_router.post("/layout/generate")
async def generate_layout(request: LayoutGenerateRequest, current_user: dict = Depends(get_current_user)):
    """Generate print-ready layout sheets"""
    
    # Get photo dimensions
    if request.photo_size == "custom":
        photo_width = request.custom_width or 3
        photo_height = request.custom_height or 4
    else:
        size = PHOTO_SIZES.get(request.photo_size, PHOTO_SIZES["3x4"])
        photo_width = size["width"]
        photo_height = size["height"]
    
    # Calculate grid
    usable_width = SHEET_WIDTH - (2 * MARGIN)
    usable_height = SHEET_HEIGHT - (2 * MARGIN)
    
    cols = int(usable_width / (photo_width + SPACING))
    rows = int(usable_height / (photo_height + SPACING))
    photos_per_sheet = cols * rows
    
    # Get images
    images = await db.images.find(
        {"id": {"$in": request.image_ids}, "is_deleted": False},
        {"_id": 0}
    ).to_list(1000)
    
    if not images:
        raise HTTPException(status_code=400, detail="No valid images found")
    
    # Calculate number of sheets needed
    num_sheets = (len(images) + photos_per_sheet - 1) // photos_per_sheet
    
    # Generate sheets
    sheets = []
    sheet_width_px = int(SHEET_WIDTH * DPI)
    sheet_height_px = int(SHEET_HEIGHT * DPI)
    photo_width_px = int(photo_width * DPI)
    photo_height_px = int(photo_height * DPI)
    margin_px = int(MARGIN * DPI)
    spacing_px = int(SPACING * DPI)
    
    for sheet_idx in range(num_sheets):
        # Create white sheet
        sheet = Image.new('RGB', (sheet_width_px, sheet_height_px), 'white')
        
        start_idx = sheet_idx * photos_per_sheet
        end_idx = min(start_idx + photos_per_sheet, len(images))
        sheet_images = images[start_idx:end_idx]
        
        for i, img_data in enumerate(sheet_images):
            row = i // cols
            col = i % cols
            
            x = margin_px + col * (photo_width_px + spacing_px)
            y = margin_px + row * (photo_height_px + spacing_px)
            
            try:
                # Get image from storage
                data, _ = get_object(img_data["storage_path"])
                img = Image.open(io.BytesIO(data))
                
                # Apply transformations
                if img_data.get("rotation", 0) != 0:
                    img = img.rotate(-img_data["rotation"], expand=True)
                
                if img_data.get("brightness", 1.0) != 1.0:
                    from PIL import ImageEnhance
                    enhancer = ImageEnhance.Brightness(img)
                    img = enhancer.enhance(img_data["brightness"])
                
                if img_data.get("crop_data"):
                    crop = img_data["crop_data"]
                    img = img.crop((crop["x"], crop["y"], crop["x"] + crop["width"], crop["y"] + crop["height"]))
                
                # Resize to fit
                img = img.resize((photo_width_px, photo_height_px), Image.LANCZOS)
                
                # Paste onto sheet
                sheet.paste(img, (x, y))
                
            except Exception as e:
                logger.error(f"Failed to process image for layout: {e}")
        
        # Add cutting marks
        draw_color = (200, 200, 200)
        from PIL import ImageDraw
        draw = ImageDraw.Draw(sheet)
        
        # Draw grid lines for cutting
        for col in range(cols + 1):
            x = margin_px + col * (photo_width_px + spacing_px) - spacing_px // 2
            if col < cols:
                x = margin_px + col * (photo_width_px + spacing_px)
            draw.line([(x, 0), (x, 20)], fill=draw_color, width=1)
            draw.line([(x, sheet_height_px - 20), (x, sheet_height_px)], fill=draw_color, width=1)
        
        for row in range(rows + 1):
            y = margin_px + row * (photo_height_px + spacing_px) - spacing_px // 2
            if row < rows:
                y = margin_px + row * (photo_height_px + spacing_px)
            draw.line([(0, y), (20, y)], fill=draw_color, width=1)
            draw.line([(sheet_width_px - 20, y), (sheet_width_px, y)], fill=draw_color, width=1)
        
        # Save sheet to storage
        sheet_id = str(uuid.uuid4())
        output = io.BytesIO()
        sheet.save(output, format='PNG', dpi=(DPI, DPI))
        sheet_data = output.getvalue()
        
        storage_path = f"{APP_NAME}/layouts/{request.order_id}/{sheet_id}.png"
        result = put_object(storage_path, sheet_data, "image/png")
        
        sheets.append({
            "sheet_number": sheet_idx + 1,
            "storage_path": result["path"],
            "images_count": len(sheet_images)
        })
    
    # Update order
    now = datetime.now(timezone.utc).isoformat()
    await db.orders.update_one(
        {"order_id": request.order_id},
        {"$set": {
            "design_status": "GENERATED",
            "design_generated_time": now,
            "photo_size": request.photo_size,
            "updated_at": now
        }}
    )
    
    # Store layout info
    layout_doc = {
        "id": str(uuid.uuid4()),
        "order_id": request.order_id,
        "photo_size": request.photo_size,
        "sheets": sheets,
        "photos_per_sheet": photos_per_sheet,
        "total_sheets": num_sheets,
        "created_at": now
    }
    await db.layouts.insert_one(layout_doc)
    
    return {
        "success": True,
        "layout_id": layout_doc["id"],
        "total_sheets": num_sheets,
        "photos_per_sheet": photos_per_sheet,
        "sheets": sheets
    }

@api_router.get("/layout/{order_id}")
async def get_layout(order_id: str, current_user: dict = Depends(get_current_user)):
    """Get layout for an order"""
    layout = await db.layouts.find_one(
        {"order_id": order_id},
        {"_id": 0},
        sort=[("created_at", -1)]
    )
    if not layout:
        raise HTTPException(status_code=404, detail="Layout not found")
    return layout

@api_router.get("/layout/sheet/{order_id}/{sheet_number}")
async def download_layout_sheet(
    order_id: str,
    sheet_number: int,
    format: str = "png",
    authorization: str = Header(None),
    auth: str = Query(None)
):
    """Download a specific layout sheet"""
    # Validate auth
    token = None
    if authorization and authorization.startswith("Bearer "):
        token = authorization.split(" ")[1]
    elif auth:
        token = auth
    
    if not token:
        raise HTTPException(status_code=401, detail="Authentication required")
    
    try:
        jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except:
        raise HTTPException(status_code=401, detail="Invalid token")
    
    layout = await db.layouts.find_one(
        {"order_id": order_id},
        {"_id": 0},
        sort=[("created_at", -1)]
    )
    if not layout:
        raise HTTPException(status_code=404, detail="Layout not found")
    
    sheet = next((s for s in layout["sheets"] if s["sheet_number"] == sheet_number), None)
    if not sheet:
        raise HTTPException(status_code=404, detail="Sheet not found")
    
    try:
        data, content_type = get_object(sheet["storage_path"])
        
        if format == "jpg" or format == "jpeg":
            img = Image.open(io.BytesIO(data))
            output = io.BytesIO()
            img.convert('RGB').save(output, format='JPEG', quality=95, dpi=(DPI, DPI))
            data = output.getvalue()
            content_type = "image/jpeg"
        elif format == "pdf":
            img = Image.open(io.BytesIO(data))
            output = io.BytesIO()
            
            # Create PDF
            c = pdf_canvas.Canvas(output, pagesize=(SHEET_WIDTH * inch, SHEET_HEIGHT * inch))
            
            # Save image temporarily
            img_buffer = io.BytesIO()
            img.save(img_buffer, format='PNG')
            img_buffer.seek(0)
            
            from reportlab.lib.utils import ImageReader
            c.drawImage(ImageReader(img_buffer), 0, 0, SHEET_WIDTH * inch, SHEET_HEIGHT * inch)
            c.save()
            
            data = output.getvalue()
            content_type = "application/pdf"
        
        return Response(content=data, media_type=content_type)
    except Exception as e:
        logger.error(f"Failed to download sheet: {e}")
        raise HTTPException(status_code=500, detail="Failed to download sheet")

@api_router.get("/layout/download/{order_id}")
async def download_all_sheets(
    order_id: str,
    format: str = "zip",
    authorization: str = Header(None),
    auth: str = Query(None)
):
    """Download all sheets as ZIP"""
    # Validate auth
    token = None
    if authorization and authorization.startswith("Bearer "):
        token = authorization.split(" ")[1]
    elif auth:
        token = auth
    
    if not token:
        raise HTTPException(status_code=401, detail="Authentication required")
    
    try:
        jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except:
        raise HTTPException(status_code=401, detail="Invalid token")
    
    layout = await db.layouts.find_one(
        {"order_id": order_id},
        {"_id": 0},
        sort=[("created_at", -1)]
    )
    if not layout:
        raise HTTPException(status_code=404, detail="Layout not found")
    
    # Create ZIP
    zip_buffer = io.BytesIO()
    with zipfile.ZipFile(zip_buffer, 'w', zipfile.ZIP_DEFLATED) as zip_file:
        for sheet in layout["sheets"]:
            try:
                data, _ = get_object(sheet["storage_path"])
                zip_file.writestr(f"sheet_{sheet['sheet_number']}.png", data)
            except Exception as e:
                logger.error(f"Failed to add sheet to ZIP: {e}")
    
    zip_buffer.seek(0)
    return Response(
        content=zip_buffer.getvalue(),
        media_type="application/zip",
        headers={"Content-Disposition": f"attachment; filename=order_{order_id}_sheets.zip"}
    )

# ==================== PDF EXPORT FROM CANVAS ====================

class PDFExportRequest(BaseModel):
    order_id: str
    sheet_number: int
    image_data: str  # Base64 encoded image from canvas

@api_router.post("/layout/export-pdf")
async def export_canvas_to_pdf(request: PDFExportRequest, current_user: dict = Depends(get_current_user)):
    """Export canvas data to PDF at 300 DPI"""
    try:
        # Decode base64 image
        if ',' in request.image_data:
            img_data = base64.b64decode(request.image_data.split(',')[1])
        else:
            img_data = base64.b64decode(request.image_data)
        
        # Open image
        img = Image.open(io.BytesIO(img_data))
        
        # Create PDF
        pdf_buffer = io.BytesIO()
        c = pdf_canvas.Canvas(pdf_buffer, pagesize=(SHEET_WIDTH * inch, SHEET_HEIGHT * inch))
        
        # Save image to buffer
        img_buffer = io.BytesIO()
        img.save(img_buffer, format='PNG')
        img_buffer.seek(0)
        
        from reportlab.lib.utils import ImageReader
        c.drawImage(ImageReader(img_buffer), 0, 0, SHEET_WIDTH * inch, SHEET_HEIGHT * inch)
        c.save()
        
        pdf_buffer.seek(0)
        
        return Response(
            content=pdf_buffer.getvalue(),
            media_type="application/pdf",
            headers={"Content-Disposition": f"attachment; filename={request.order_id}_sheet_{request.sheet_number}.pdf"}
        )
    except Exception as e:
        logger.error(f"PDF export failed: {e}")
        raise HTTPException(status_code=500, detail="PDF export failed")

# ==================== PRODUCTION DASHBOARD ====================

@api_router.get("/production/orders")
async def get_production_orders(
    status: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    skip: int = 0,
    limit: int = 50,
    current_user: dict = Depends(get_current_user)
):
    """Get orders ready for production"""
    query = {"order_status": {"$in": ["READY_FOR_PRINT", "PRINTED", "SHIPPED"]}}
    
    if status:
        query["order_status"] = status
    
    if date_from:
        query["created_at"] = {"$gte": date_from}
    if date_to:
        if "created_at" in query:
            query["created_at"]["$lte"] = date_to
        else:
            query["created_at"] = {"$lte": date_to}
    
    orders = await db.orders.find(query, {"_id": 0}).sort("updated_at", -1).skip(skip).limit(limit).to_list(limit)
    return orders

@api_router.post("/production/mark-printed/{order_id}")
async def mark_order_printed(order_id: str, current_user: dict = Depends(get_current_user)):
    """Mark order as printed"""
    result = await db.orders.update_one(
        {"order_id": order_id},
        {"$set": {
            "order_status": "PRINTED",
            "updated_at": datetime.now(timezone.utc).isoformat()
        }}
    )
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Order not found")
    return {"success": True}

@api_router.post("/production/ship/{order_id}")
async def ship_order(order_id: str, current_user: dict = Depends(get_current_user)):
    """Mark order as shipped"""
    result = await db.orders.update_one(
        {"order_id": order_id},
        {"$set": {
            "order_status": "SHIPPED",
            "updated_at": datetime.now(timezone.utc).isoformat()
        }}
    )
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Order not found")
    return {"success": True}

# ==================== EXPORT ====================

@api_router.get("/export/orders")
async def export_orders(
    format: str = "csv",
    current_user: dict = Depends(get_current_user)
):
    """Export orders as CSV or Excel"""
    orders = await db.orders.find({}, {"_id": 0}).to_list(10000)
    
    if format == "csv":
        import csv
        output = io.StringIO()
        if orders:
            writer = csv.DictWriter(output, fieldnames=orders[0].keys())
            writer.writeheader()
            writer.writerows(orders)
        
        return Response(
            content=output.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=orders.csv"}
        )
    elif format == "excel":
        import pandas as pd
        df = pd.DataFrame(orders)
        output = io.BytesIO()
        df.to_excel(output, index=False)
        output.seek(0)
        
        return Response(
            content=output.getvalue(),
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers={"Content-Disposition": "attachment; filename=orders.xlsx"}
        )
    
    raise HTTPException(status_code=400, detail="Invalid format")

# ==================== CLEANUP ====================

@api_router.post("/cleanup/old-files")
async def cleanup_old_files(current_user: dict = Depends(get_current_user)):
    """Cleanup old files (soft delete) - images older than 60 days, layouts older than 30 days"""
    if current_user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    
    now = datetime.now(timezone.utc)
    
    # Mark old images as deleted (60 days)
    cutoff_images = (now - timedelta(days=60)).isoformat()
    images_result = await db.images.update_many(
        {"created_at": {"$lt": cutoff_images}, "is_deleted": False},
        {"$set": {"is_deleted": True}}
    )
    
    # Mark old layouts as deleted (30 days) - we'll add is_deleted field
    cutoff_layouts = (now - timedelta(days=30)).isoformat()
    layouts_result = await db.layouts.update_many(
        {"created_at": {"$lt": cutoff_layouts}},
        {"$set": {"is_deleted": True}}
    )
    
    return {
        "images_cleaned": images_result.modified_count,
        "layouts_cleaned": layouts_result.modified_count
    }

# ==================== ROOT ====================

@api_router.get("/")
async def root():
    return {"message": "PixelFlow Studio API", "version": "1.0.0"}

# Include router and middleware
app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.on_event("startup")
async def startup():
    try:
        init_storage()
        logger.info("PixelFlow Studio started successfully")
    except Exception as e:
        logger.error(f"Startup error: {e}")

@app.on_event("shutdown")
async def shutdown_db_client():
    client.close()
