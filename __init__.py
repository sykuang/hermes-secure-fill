from pathlib import Path

from .rules import Fill, schema


__version__ = '1.0.0'
TOOLSET = 'hermes-secure-fill'


def register(ctx):
    fill = Fill(ctx)
    fill.hook = ctx.register_hook('transform_tool_result', fill.callback)
    for name in ('secure_fill', 'secure_fill_chat'):
        tool = schema(name)
        ctx.register_tool(name=name, toolset=TOOLSET, schema=tool, handler=fill.handle, description=tool['description'])
    skill_md = Path(__file__).resolve().parent / 'skills' / 'secure-fill' / 'SKILL.md'
    if skill_md.is_file():
        ctx.register_skill('secure-fill', skill_md)
