"use server";

import { prisma } from "@/lib/db";

export async function deleteProduct(id: string) {
  await prisma.product.delete({ where: { id } });
}

export async function saveProfile(id: string, data: { name: string; bio: string }) {
  await prisma.user.update({ where: { id }, data });
}
