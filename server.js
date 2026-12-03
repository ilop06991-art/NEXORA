
require("dotenv").config();

const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const fs = require("fs");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;

for (const key of ["JWT_SECRET", "ADMIN_EMAIL", "ADMIN_PASSWORD", "MODEL_API_URL", "MODEL_API_KEY", "MODEL_NAME"]) {
  if (!process.env[key]) {
    throw new Error("Missing server setting: " + key);
  }
}

app.use(helmet());
app.use(cors());
app.use(express.json({limit:"1mb"}));

const dataDir = process.env.DATA_DIR || path.join(__dirname,"data");
fs.mkdirSync(dataDir,{recursive:true});

const dbFile = path.join(dataDir,"users.json");

if(!fs.existsSync(dbFile)){
 fs.writeFileSync(dbFile,"[]");
}

function readUsers(){
 return JSON.parse(fs.readFileSync(dbFile,"utf8"));
}

function writeUsers(users){
 fs.writeFileSync(dbFile+".tmp",JSON.stringify(users,null,2));
 fs.renameSync(dbFile+".tmp",dbFile);
}

function sign(user){
 return jwt.sign(
  {id:user.id,email:user.email,role:user.role},
  process.env.JWT_SECRET,
  {expiresIn:"12h"}
 );
}

function auth(req,res,next){
 const header=req.headers.authorization||"";
 const token=header.startsWith("Bearer ")?header.slice(7):"";
 try{
  if(!token)throw new Error();
  req.user=jwt.verify(token,process.env.JWT_SECRET);
  next();
 }catch{
  res.status(401).json({error:"يرجى تسجيل الدخول"});
 }
}

app.get("/api/health",(req,res)=>{
 res.json({status:"online",app:"NEXORA"});
});

app.post("/api/auth/register",async(req,res)=>{
 try{
  const email=String(req.body.email||"").trim().toLowerCase();
  const password=String(req.body.password||"");

  if(!email.includes("@")||password.length<8){
   return res.status(400).json({error:"البريد غير صحيح أو كلمة المرور قصيرة"});
  }

  if(email===process.env.ADMIN_EMAIL.toLowerCase()){
   return res.status(403).json({error:"هذا البريد مخصص للمطوّر"});
  }

  const users=readUsers();
  if(users.some(u=>u.email===email)){
   return res.status(409).json({error:"الحساب موجود مسبقاً"});
  }

  const user={
   id:Date.now().toString(),
   email,
   passwordHash:await bcrypt.hash(password,12),
   role:"user"
  };

  users.push(user);
  writeUsers(users);

  res.json({
   token:sign(user),
   user:{id:user.id,email:user.email,role:user.role}
  });
 }catch(error){
  console.error(error);
  res.status(500).json({error:"تعذر إنشاء الحساب"});
 }
});

app.post("/api/auth/login",async(req,res)=>{
 try{
  const email=String(req.body.email||"").trim().toLowerCase();
  const password=String(req.body.password||"");

  if(!email||!password){
   return res.status(400).json({error:"أدخل بيانات الدخول"});
  }

  let user;

  if(email===process.env.ADMIN_EMAIL.toLowerCase()){
   const valid=await bcrypt.compare(
    password,
    await bcrypt.hash(process.env.ADMIN_PASSWORD,12)
   );

   if(!valid){
    return res.status(401).json({error:"بيانات الدخول غير صحيحة"});
   }

   user={
    id:"developer",
    email,
    role:"developer"
   };
  }else{
   user=readUsers().find(u=>u.email===email);

   if(!user||!(await bcrypt.compare(password,user.passwordHash))){
    return res.status(401).json({error:"بيانات الدخول غير صحيحة"});
   }
  }

  res.json({
   token:sign(user),
   user:{id:user.id,email:user.email,role:user.role}
  });
 }catch(error){
  console.error(error);
  res.status(500).json({error:"خطأ في الخادم"});
 }
});

app.get("/api/me",auth,(req,res)=>{
 res.json({user:req.user});
});

app.post("/api/chat",auth,async(req,res)=>{
 try{
  const messages=req.body.messages;

  if(!Array.isArray(messages)||!messages.length){
   return res.status(400).json({error:"أرسل رسالة أولاً"});
  }

  const isDeveloper=req.user.role==="developer";

  const systemMessage={
   role:"system",
   content:
    "أنت NEXORA، مساعد ذكي يساعد في الشرح والتحليل والبرمجة. " +
    "كن واضحاً ودقيقاً ولا تدّع تنفيذ أعمال لم تنفذها. " +
    "التزم بقواعد السلامة. " +
    (isDeveloper
     ?"حساب المستخدم مطوّر؛ قدم تفاصيل تقنية وتحليلاً أعمق عند الحاجة."
     :"قدم إجابات مفيدة وواضحة.")
  };

  const safeMessages=messages
   .filter(m=>m&&["user","assistant"].includes(m.role)&&typeof m.content==="string")
   .slice(-20)
   .map(m=>({role:m.role,content:m.content.slice(0,12000)}));

  const upstream=await fetch(process.env.MODEL_API_URL,{
   method:"POST",
   headers:{
    "Content-Type":"application/json",
    "Authorization":"Bearer "+process.env.MODEL_API_KEY
   },
   body:JSON.stringify({
    model:process.env.MODEL_NAME,
    messages:[systemMessage,...safeMessages],
    stream:true,
    max_tokens:isDeveloper?5000:2500
   })
  });

  if(!upstream.ok){
   console.error("Model provider returned:",upstream.status);
   return res.status(502).json({error:"خدمة الذكاء الاصطناعي غير متاحة"});
  }

  res.setHeader("Content-Type","text/plain; charset=utf-8");
  res.setHeader("Cache-Control","no-cache");

  const reader=upstream.body.getReader();
  const decoder=new TextDecoder();
  let buffer="";

  while(true){
   const {value,done}=await reader.read();
   if(done)break;

   buffer+=decoder.decode(value,{stream:true});
   const lines=buffer.split("\n");
   buffer=lines.pop()||"";

   for(const line of lines){
    if(!line.startsWith("data:"))continue;
    const data=line.slice(5).trim();
    if(!data||data==="[DONE]")continue;

    try{
     const parsed=JSON.parse(data);
     const content=parsed.choices?.[0]?.delta?.content;
     if(typeof content==="string")res.write(content);
    }catch{}
   }
  }

  res.end();
 }catch(error){
  console.error(error);
  if(!res.headersSent){
   res.status(500).json({error:"حدث خطأ أثناء المحادثة"});
  }else{
   res.end();
  }
 }
});

app.listen(PORT,"0.0.0.0",()=>{
 console.log("NEXORA server running on "+PORT);
});
