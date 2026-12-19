class GradeLookup
  def method_missing(subject_name, *arguments)
    subject_name == :physics_grade ? 'A' : super
  end

  def respond_to_missing?(subject_name, include_private = false)
    subject_name == :physics_grade || super
  end
end
