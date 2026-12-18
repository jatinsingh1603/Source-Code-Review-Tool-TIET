require "yaml"
require "json"

class Statement
  def self.restore(blob)
    Marshal.load(blob)
  end

  def self.settings(text)
    YAML.load(text)
  end

  def self.parse(text)
    JSON.load(text)
  end

  def total(expression)
    eval(expression)
  end

  def export(target)
    open(target)
  end
end
