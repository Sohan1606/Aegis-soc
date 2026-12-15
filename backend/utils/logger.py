import logging, json
class JsonFormatter(logging.Formatter):
 def format(self,record): return json.dumps({'level':record.levelname,'logger':record.name,'message':record.getMessage(),'time':self.formatTime(record)},ensure_ascii=False)
def configure_logging(level='INFO'):
 handler=logging.StreamHandler();handler.setFormatter(JsonFormatter());root=logging.getLogger();root.handlers[:]=[handler];root.setLevel(level)
