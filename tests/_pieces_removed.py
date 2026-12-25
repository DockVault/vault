"""A request that ends an upload, waited for with the removal of its pieces: the server lets that run on by itself, and
no answer waits for it (app/core/upload_pieces.py, Readings.leave)."""
import asyncio

from app.core import upload_pieces


async def to_the_end(request):
    try:
        return await request
    finally:
        here = asyncio.get_running_loop()
        await asyncio.gather(*(one for one in list(upload_pieces.readings._left) if one.get_loop() is here))
