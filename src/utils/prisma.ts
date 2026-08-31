import { PrismaClient } from '@prisma/client';

// We create ONE PrismaClient instance and reuse it everywhere.
// Creating a new one per request would exhaust your database's
// connection pool under load — this is a common beginner mistake.
export const prisma = new PrismaClient();