import OpenAI from "openai";
import Anthropic from "@anthropic-ai/sdk";

// ruleid: llm-sdk-in-browser
const openai = new OpenAI({ apiKey: key, dangerouslyAllowBrowser: true });

// ruleid: llm-sdk-in-browser
const claude = new Anthropic({ dangerouslyAllowBrowser: true, apiKey: key });

// ok: llm-sdk-in-browser
const serverClient = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
