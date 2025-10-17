#! /usr/bin/env python3
import os

import discord
import aiosqlite
import argon2
import asyncio
import struct

from discord import app_commands
from dataclasses import dataclass
from enum import Enum

database = None;

password_hasher = argon2.PasswordHasher.from_parameters(argon2.profiles.RFC_9106_LOW_MEMORY);

GUILD = discord.Object(id=int(os.getenv("DISCORD_GUILD")));
DROP_ROLES = [1427418322265178277, 1427417700665393324];

def memberHasAnyRoleById(member: discord.Member, role_ids):
    for role_id in role_ids:
        for role in member.roles:
            if role.id == role_id:
                return True;

    return False;

@dataclass
class AuthRequest:
    username: str
    password: str

    @classmethod
    async def deserialize(self, reader: asyncio.StreamReader):
        username_len, password_len = struct.unpack("<HH", await reader.readexactly(4));
        username = (await reader.readexactly(username_len)).decode("utf-8");
        password = (await reader.readexactly(password_len)).decode("utf-8");

        return self(username, password);

class AuthResponse(Enum):
    # The password is correct
    success = 0

    # The password is incorrect
    failure = 1

    # The username does not exist
    unregistered = 2

    def serialize(self) -> bytes:
        return struct.pack("B", self.value);

async def handle_auth_request(reader, writer):
    request = await AuthRequest.deserialize(reader);

    async with database.execute("SELECT hashed_password FROM user WHERE username = ?", [request.username]) as cursor:
        row = await cursor.fetchone();
        if row is None:
            writer.write(AuthResponse.unregistered.serialize());
            return;
        try:                
            password_hasher.verify(row[0], request.password);
        except argon2.exceptions.VerifyMismatchError:
            writer.write(AuthResponse.failure.serialize());
            return;
        except Exception:
            writer.write(AuthResponse.failure.serialize());
            raise;

    writer.write(AuthResponse.success.serialize());

async def serve_auth(reader, writer):
    while True:
        try:
            await handle_auth_request(reader, writer);
            await writer.drain();
        except Exception as e:
            print('Exception while handling auth request:', e);
            writer.close();
            break;

intents = discord.Intents.default();
client = discord.Client(intents=intents);
tree = app_commands.CommandTree(client);

@tree.command(
    name="drop",
    description="Free up a username for others to use.",
)
@app_commands.describe(
    username='In-game username, including all color codes!',
)
async def drop(interaction: discord.Interaction, username: str):
    await database.execute("BEGIN IMMEDIATE");
    try:
        if memberHasAnyRoleById(interaction.user, DROP_ROLES):
            await database.execute("DELETE FROM user WHERE username = ?", [username]);
        else:
            async with database.execute("DELETE FROM user WHERE username = ? and owner_id = ?", [username, str(interaction.user.id)]) as cursor:
                if cursor.rowcount == 0:
                    await interaction.response.send_message("You cannot drop this username because you do not own it.", ephemeral=True);
    except Exception as e:
        try:
            await interaction.response.send_message(str(e), ephemeral=True);
        except Exception:
            pass;

        print(e);
        await database.execute("ROLLBACK");
        raise;

    await database.execute("COMMIT");

    await interaction.response.send_message("Username dropped.", ephemeral=True);

@tree.command(
    name="register",
    description="Register to play on Ashframe",
)
@app_commands.describe(
    username='In-game username, including all color codes!',
    password='Your password for logging in. Don\'t reuse passwords. Anyone on the same wifi as you will see this.',
)
async def register(interaction: discord.Interaction, username: str, password: str):
    await database.execute("BEGIN IMMEDIATE");
    try:
        async with database.execute("INSERT INTO user(username, hashed_password, owner_id) VALUES (?, ?, ?) ON CONFLICT(username) DO UPDATE SET hashed_password = ?, owner_id = ? WHERE owner_id = ?", [
                username,
                password_hasher.hash(password.encode("utf-8")),
                str(interaction.user.id),
                password_hasher.hash(password.encode("utf-8")),
                str(interaction.user.id),
                str(interaction.user.id),
        ]) as cursor:
            if cursor.rowcount == 0:
                await interaction.response.send_message("You are not the owner of this username.", ephemeral=True);
    except Exception as e:
        try:
            await interaction.response.send_message(str(e), ephemeral=True);
        except Exception:
            pass;

        print(e);
        await database.execute("ROLLBACK");
        raise;

    await database.execute("COMMIT");

    await interaction.response.send_message("Password set.", ephemeral=True);

@tree.command(
    name="whois",
    description="Determine who owns an Ashframe user account",
)
@app_commands.describe(
    username='In-game username, including all color codes!',
)
async def whois(interaction: discord.Interaction, username: str):
    try:
        async with database.execute("SELECT owner_id FROM user WHERE username = ?", [username]) as cursor:
            row = await cursor.fetchone();
            if row is None:
                await interaction.response.send_message(f"{username} is unclaimed.", ephemeral=True);
                return;
            await interaction.response.send_message(f"The owner of {username} is <@{row[0]}>", ephemeral=True);
    except Exception as e:
        try:
            await interaction.response.send_message(str(e), ephemeral=True);
        except Exception:
            pass;

        print(e);


@client.event
async def on_ready():
    print("getting ready...");
    await tree.sync();
    print("tree synced");
    await tree.sync(guild=GUILD);
    print(f"tree synced");
    tree.copy_global_to(GUILD);
    print(f"tree synced to {GUILD}");


    
async def main():
    global database
    database = await aiosqlite.connect("shittyauth.sqlite3")
    await database.execute("PRAGMA journal_mode=WAL");
    await database.execute("CREATE TABLE IF NOT EXISTS user(username TEXT UNIQUE PRIMARY KEY NOT NULL, hashed_password TEXT NOT NULL, owner_id TEXT NOT NULL)");
    async with asyncio.TaskGroup() as group:
        try: 
            group.create_task(client.start(os.getenv("DISCORD_TOKEN")), name="discord");
            # FIXME: it doesn't matter much until the game gets
            # encryption, but we should REALLY be using encryption here.
            auth_server = await asyncio.start_server(serve_auth, '0.0.0.0', 42071);
            print(f'Authentication server available on {", ".join(str(sock.getsockname()) for sock in auth_server.sockets)}');
            group.create_task(auth_server.serve_forever());
        except KeyboardInterrupt:
            group._abort();
            pass;


asyncio.run(main())
